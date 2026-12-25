//! New device verification, the Bitwarden "New device login protection" feature: a password login
//! from an unknown device first has to be confirmed with a code mailed to the account address.
//!
//! Reference: <https://github.com/bitwarden/server/blob/main/src/Identity/IdentityServer/RequestValidators/DeviceValidator.cs>

use std::time::Duration;

use chrono::{NaiveDateTime, TimeDelta, Utc, naive::serde::ts_seconds};
use rocket::{
    Route,
    request::{FromRequest, Outcome},
    serde::json::Json,
};

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, PasswordOrOtpData, core::two_factor::protected_actions::ProtectedActionData},
    auth::{ClientHeaders, ClientIp, Headers},
    crypto,
    db::{
        DbConn,
        models::{Device, DeviceId, EventType, TwoFactor, TwoFactorType, User},
    },
    error::{Error, ErrorEvent},
    mail,
};

pub fn routes() -> Vec<Route> {
    routes![resend_new_device_otp, put_verify_devices, post_verify_devices]
}

/// Accounts younger than this are exempt upstream.
const NEW_ACCOUNT_EXEMPTION_HOURS: i64 = 24;

/// Upstream's `DefaultOtpTokenProviderOptions`: a six digit code that is valid for five minutes.
const CODE_DIGITS: u8 = 6;
const CODE_LIFETIME_SECONDS: i64 = 5 * 60;

/// Preserve the pending device identifier for resend requests from older mobile clients.
const PENDING_DEVICE_SECONDS: i64 = 15 * 60;

/// Upstream's `Device.MaxIdentifierLength`.
const MAX_DEVICE_IDENTIFIER_LENGTH: usize = 50;

/// Data stored in the `twofactor` table under [`TwoFactorType::NewDeviceVerification`]. Only read
/// and written here, so a code issued for a new device can never authorize anything else.
#[derive(Debug, Serialize, Deserialize)]
pub struct NewDeviceVerificationData {
    /// `None` once the code was redeemed. The device is kept for a resend.
    pub token: Option<String>,
    #[serde(with = "ts_seconds")]
    pub token_sent: NaiveDateTime,
    pub device_identifier: DeviceId,
    pub security_stamp: String,
}

impl NewDeviceVerificationData {
    fn new(token: String, device_identifier: DeviceId, security_stamp: String) -> Self {
        Self {
            token: Some(token),
            token_sent: Utc::now().naive_utc(),
            device_identifier,
            security_stamp,
        }
    }

    fn to_json(&self) -> String {
        serde_json::to_string(&self).unwrap()
    }

    fn from_json(string: &str) -> Result<Self, Error> {
        if let Ok(data) = serde_json::from_str(string) {
            Ok(data)
        } else {
            err!("Could not decode NewDeviceVerificationData from string")
        }
    }

    fn time_since_sent(&self) -> TimeDelta {
        Utc::now().naive_utc() - self.token_sent
    }

    fn is_expired(&self, max_age_seconds: i64) -> bool {
        self.time_since_sent().num_seconds() > max_age_seconds
    }

    fn matches_device_and_stamp(&self, device_id: &DeviceId, security_stamp: &str) -> bool {
        &self.device_identifier == device_id && self.security_stamp == security_stamp
    }
}

#[expect(clippy::struct_excessive_bools, reason = "Every condition upstream checks, kept separate to stay testable")]
#[derive(Clone, Copy)]
pub struct NewDeviceState<'a> {
    pub enforced: bool,
    pub verify_devices: bool,
    /// The account is younger than the Bitwarden exemption period.
    pub recently_created: bool,
    pub has_two_factor: bool,
    pub known_device: bool,
    pub has_devices: bool,
    pub new_device_otp: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewDeviceAction {
    Skip,
    Verify,
    Challenge,
}

/// Mirrors `DeviceValidator.HandleNewDeviceVerificationAsync` of the Bitwarden server.
pub fn new_device_action(state: NewDeviceState<'_>) -> NewDeviceAction {
    // A non-empty code implies an unknown device, upstream skips the lookup for it.
    if state.new_device_otp.is_none_or(str::is_empty) && state.known_device {
        return NewDeviceAction::Skip;
    }

    // Upstream skips device verification for 2FA users entirely, they keep their existing flow.
    if !state.enforced || !state.verify_devices || state.recently_created || state.has_two_factor {
        return NewDeviceAction::Skip;
    }

    // An empty code counts as a wrong code upstream.
    if state.new_device_otp.is_some() {
        return NewDeviceAction::Verify;
    }

    // A user without any device is a freshly registered user.
    if !state.has_devices {
        return NewDeviceAction::Skip;
    }

    NewDeviceAction::Challenge
}

const DEVICE_ERROR: &str = "device_error";

/// The clients match `ErrorModel.Message` literally to switch to their new device verification
/// screen and show `error_description`. See `api.service.ts` and
/// `new-device-verification.component.ts` in `bitwarden/clients`.
fn device_error(description: &str, message: &str) -> Error {
    let body = json!({
        "error": DEVICE_ERROR,
        "error_description": description,
        "ErrorModel": {
            "Message": message,
            "Object": "error"
        }
    });
    Error::from((description, body)).with_event(ErrorEvent {
        event: EventType::UserFailedLogIn,
    })
}

fn verification_required_error() -> Error {
    device_error("New device verification required", "new device verification required")
}

fn invalid_otp_error() -> Error {
    device_error("Invalid New Device OTP", "invalid new device otp")
}

fn missing_device_error() -> Error {
    device_error("No device information provided", "no device information provided")
}

fn auth_request_error() -> Error {
    device_error(
        "Auth requests are not supported on unknown devices",
        "auth request flow unsupported on unknown device",
    )
}

/// Whether a login failed one of the checks in here.
pub fn is_device_error(error: &Error) -> bool {
    error.json_error() == Some(DEVICE_ERROR)
}

/// Upstream's delay after a failed check, to slow down guessing. Takes the database connection, so that waiting requests
/// can't use up the pool.
pub async fn delay_failure(conn: DbConn) {
    drop(conn);
    tokio::time::sleep(Duration::from_secs(2)).await;
}

/// Adds who failed to the log, like the other login errors do. The response to the client stays the same.
fn with_login_context(error: Error, user: &User, ip: &ClientIp) -> Error {
    let message = format!("{}. IP: {}. Username: {}.", error.message(), ip.ip, user.email);
    error.with_msg(message)
}

/// Has to run before the device is stored. Errors are the exact responses the Bitwarden clients expect.
pub async fn validate_new_device_login(
    user: &mut User,
    device_id: &DeviceId,
    device_type: i32,
    new_device_otp: Option<&str>,
    is_auth_request: bool,
    ip: &ClientIp,
    conn: &DbConn,
) -> EmptyResult {
    let enforced = CONFIG.new_device_verification() && CONFIG.mail_enabled();

    // Upstream treats an identifier that it can't store as missing, instead of sending a code for it.
    let identifier = device_id.to_string();
    if enforced && (identifier.trim().is_empty() || identifier.len() > MAX_DEVICE_IDENTIFIER_LENGTH) {
        return Err(with_login_context(missing_device_error(), user, ip));
    }

    // Login with device re-uses the password grant, but upstream only supports it on a known device. That doesn't
    // depend on any setting, and a device that sends a code counts as unknown.
    if is_auth_request {
        let known_device = new_device_otp.is_none_or(str::is_empty)
            && Device::find_known_by_uuid_and_user(device_id, &user.uuid, conn).await.is_some();
        if known_device {
            return Ok(());
        }
        return Err(with_login_context(auth_request_error(), user, ip));
    }

    let recently_created = Utc::now().naive_utc() - user.created_at < TimeDelta::hours(NEW_ACCOUNT_EXEMPTION_HOURS);

    // Avoids the queries below, `new_device_action` would return `Skip` for each of these too.
    if !enforced || !user.verify_devices || recently_created {
        return Ok(());
    }

    let known_device = Device::find_known_by_uuid_and_user(device_id, &user.uuid, conn).await.is_some();
    let has_devices = known_device || Device::has_any_by_user(&user.uuid, conn).await;
    let state = NewDeviceState {
        enforced,
        verify_devices: user.verify_devices,
        recently_created,
        has_two_factor: !TwoFactor::find_by_user(&user.uuid, conn).await.is_empty(),
        known_device,
        has_devices,
        new_device_otp,
    };

    match new_device_action(state) {
        NewDeviceAction::Skip => Ok(()),
        NewDeviceAction::Verify => {
            if !validate_otp(new_device_otp.unwrap_or_default(), user, device_id, conn).await? {
                return Err(with_login_context(invalid_otp_error(), user, ip));
            }

            // The user proved access to their mailbox, so upstream marks the address as verified.
            if user.verified_at.is_none() {
                user.verified_at = Some(Utc::now().naive_utc());
                user.save(conn).await?;
            }
            Ok(())
        }
        NewDeviceAction::Challenge => {
            send_otp(user, device_id, device_type, ip, conn).await?;
            Err(with_login_context(verification_required_error(), user, ip))
        }
    }
}

async fn send_otp(user: &User, device_id: &DeviceId, device_type: i32, ip: &ClientIp, conn: &DbConn) -> EmptyResult {
    // Bitwarden replaces the pending code on each new challenge or resend.
    let token = crypto::generate_email_token(CODE_DIGITS);
    let data = NewDeviceVerificationData::new(token.clone(), device_id.clone(), user.security_stamp.clone());
    TwoFactor::new(user.uuid.clone(), TwoFactorType::NewDeviceVerification, data.to_json()).save(conn).await?;

    // Like upstream, an unsent code stays. Nobody knows it, and a resend without a device header needs the record.
    if let Err(e) =
        mail::send_new_device_verification(&user.email, &token, &ip.ip.to_string(), &data.token_sent, device_type).await
    {
        error!("Error sending new device verification email: {e:#?}");
        err!(
            "Could not send the new device verification email. Please contact your administrator.",
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    Ok(())
}

/// Mirrors upstream's `NewDeviceVerificationOtpStore.ValidateAndConsumeAsync`: a code can be redeemed once, and wrong
/// ones don't affect it.
async fn validate_otp(otp: &str, user: &User, device_id: &DeviceId, conn: &DbConn) -> ApiResult<bool> {
    let type_ = TwoFactorType::NewDeviceVerification;
    let Some(tf) = TwoFactor::find_by_user_and_type(&user.uuid, type_, conn).await else {
        return Ok(false);
    };
    let mut data = NewDeviceVerificationData::from_json(&tf.data)?;

    let valid = data.matches_device_and_stamp(device_id, &user.security_stamp)
        && !data.is_expired(CODE_LIFETIME_SECONDS)
        && data.token.as_ref().is_some_and(|token| crypto::ct_eq(token, otp));
    if !valid {
        return Ok(false);
    }

    // Parallel requests can read the same code. Only the one that updates the record redeems it.
    data.token = None;
    tf.replace_data(data.to_json(), conn).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResendNewDeviceOtpData {
    #[serde(alias = "Email")]
    email: String,
    #[serde(alias = "MasterPasswordHash")]
    master_password_hash: Option<String>,
    #[serde(alias = "OTP", alias = "Otp")]
    otp: Option<String>,
}

/// Current web clients identify the device via this header. Older mobile clients omit it.
struct ResendDeviceIdentifier(Option<String>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ResendDeviceIdentifier {
    type Error = &'static str;

    async fn from_request(request: &'r rocket::Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(Self(request.headers().get_one("Device-Identifier").map(str::to_owned)))
    }
}

/// Upstream's `VerifySecretAsync`. It doesn't count a wrong code, else anybody who knows the mail address could use up the
/// one a user requested for a protected action.
async fn verify_secret(secret: &PasswordOrOtpData, user: &mut User, conn: &DbConn) -> bool {
    if let Some(ref otp) = secret.otp {
        let pending = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::ProtectedActions, conn).await;
        if !pending
            .and_then(|tf| ProtectedActionData::from_json(&tf.data).ok())
            .is_some_and(|data| crypto::ct_eq(&data.token, otp))
        {
            return false;
        }
    }
    secret.validate(user, conn).await.is_ok()
}

/// Upstream's `GetPendingDeviceIdentifierAsync`: the device of the last code, independently of that code's validity.
async fn find_pending_device(user: &User, conn: &DbConn) -> ApiResult<Option<DeviceId>> {
    let type_ = TwoFactorType::NewDeviceVerification;
    let Some(tf) = TwoFactor::find_by_user_and_type(&user.uuid, type_, conn).await else {
        return Ok(None);
    };
    let pending = NewDeviceVerificationData::from_json(&tf.data)?;
    let valid = pending.security_stamp == user.security_stamp && !pending.is_expired(PENDING_DEVICE_SECONDS);
    Ok(valid.then_some(pending.device_identifier))
}

/// Mirrors the upstream resend endpoint, including its silent success for invalid secrets. Like there, neither the server
/// setting nor the one of the user matters.
#[post("/accounts/resend-new-device-otp", data = "<data>")]
async fn resend_new_device_otp(
    data: Json<ResendNewDeviceOtpData>,
    device_identifier: ResendDeviceIdentifier,
    client_headers: ClientHeaders,
    conn: DbConn,
) -> EmptyResult {
    let ip = &client_headers.ip;
    crate::ratelimit::check_limit_login(&ip.ip)?;

    let ResendDeviceIdentifier(request_device_id) = device_identifier;
    // Reject malformed identifiers before looking up the user, just like Bitwarden.
    if request_device_id.as_ref().is_some_and(|id| id.len() > MAX_DEVICE_IDENTIFIER_LENGTH) {
        err!("Invalid device identifier.");
    }

    let data: ResendNewDeviceOtpData = data.into_inner();
    if !CONFIG.mail_enabled() {
        return Ok(());
    }

    // The response doesn't tell that the password was wrong, so log it the way a login does, e.g. for fail2ban.
    let email = data.email.trim();
    let log_failure =
        || error!("Username or password is incorrect. Try again. IP: {}. Username: {}.", ip.ip, email.escape_debug());

    let Some(mut user) = User::find_by_mail(email, &conn).await else {
        log_failure();
        return Ok(());
    };

    let secret = PasswordOrOtpData {
        master_password_hash: data.master_password_hash,
        otp: data.otp,
    };
    if !verify_secret(&secret, &mut user, &conn).await {
        log_failure();
        return Ok(());
    }

    // Upstream has no disabled users. Not before the password check, else the response time tells which ones are.
    if !user.enabled {
        return Ok(());
    }

    // Old Android/iOS clients do not send the Device-Identifier header.
    let device_id = match request_device_id.filter(|id| !id.trim().is_empty()) {
        Some(id) => Some(DeviceId::from(id)),
        None => find_pending_device(&user, &conn).await?,
    };
    let Some(device_id) = device_id else {
        // An error would tell that the password was correct, so like upstream the log is the only sign.
        warn!(
            "Could not resend a new device verification code: the request identified no device and no pending device was recorded."
        );
        return Ok(());
    };

    send_otp(&user, &device_id, client_headers.device_type, ip, &conn).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetVerifyDevicesData {
    #[serde(alias = "MasterPasswordHash")]
    master_password_hash: Option<String>,
    otp: Option<String>,
    #[serde(alias = "VerifyDevices")]
    verify_devices: bool,
}

/// Current clients use `POST`, older ones and the API docs use `PUT`.
#[post("/accounts/verify-devices", data = "<data>")]
async fn post_verify_devices(data: Json<SetVerifyDevicesData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let data: SetVerifyDevicesData = data.into_inner();
    let mut user = headers.user;

    // Same user verification upstream requires for this setting.
    let secret = PasswordOrOtpData {
        master_password_hash: data.master_password_hash,
        otp: data.otp,
    };
    if secret.validate(&mut user, &conn).await.is_err() {
        delay_failure(conn).await;
        err!("User verification failed.")
    }

    user.verify_devices = data.verify_devices;
    user.save(&conn).await
}

#[put("/accounts/verify-devices", data = "<data>")]
async fn put_verify_devices(data: Json<SetVerifyDevicesData>, headers: Headers, conn: DbConn) -> EmptyResult {
    post_verify_devices(data, headers, conn).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenged() -> NewDeviceState<'static> {
        NewDeviceState {
            enforced: true,
            verify_devices: true,
            recently_created: false,
            has_two_factor: false,
            known_device: false,
            has_devices: true,
            new_device_otp: None,
        }
    }

    type Case = (&'static str, Option<&'static str>, fn(&mut NewDeviceState<'static>), NewDeviceAction);

    #[test]
    fn decision_matches_upstream() {
        use NewDeviceAction::{Challenge, Skip, Verify};

        let cases: [Case; 13] = [
            ("unknown device without 2fa", None, |_| (), Challenge),
            ("feature disabled", None, |s| s.enforced = false, Skip),
            ("user opted out", None, |s| s.verify_devices = false, Skip),
            ("account within the exemption period", None, |s| s.recently_created = true, Skip),
            ("2fa configured", None, |s| s.has_two_factor = true, Skip),
            ("2fa configured and a code sent", Some("123456"), |s| s.has_two_factor = true, Skip),
            ("known device", None, |s| s.known_device = true, Skip),
            ("account without any device", None, |s| s.has_devices = false, Skip),
            ("code sent", Some("123456"), |_| (), Verify),
            ("code sent from a known device", Some("123456"), |s| s.known_device = true, Verify),
            ("code sent without any device", Some("123456"), |s| s.has_devices = false, Verify),
            // An empty code counts as wrong, but unlike a real one it does not skip the known device lookup.
            ("empty code sent", Some(""), |_| (), Verify),
            ("empty code sent from a known device", Some(""), |s| s.known_device = true, Skip),
        ];

        for (case, new_device_otp, setup, expected) in cases {
            let mut state = challenged();
            state.new_device_otp = new_device_otp;
            setup(&mut state);
            assert_eq!(new_device_action(state), expected, "{case}");
        }
    }

    /// Guards the early return in `validate_new_device_login`.
    #[test]
    fn shortcut_only_skips_what_the_decision_skips() {
        for enforced in [false, true] {
            for verify_devices in [false, true] {
                for recently_created in [false, true] {
                    if enforced && verify_devices && !recently_created {
                        continue;
                    }
                    let state = NewDeviceState {
                        enforced,
                        verify_devices,
                        recently_created,
                        ..challenged()
                    };
                    assert_eq!(new_device_action(state), NewDeviceAction::Skip);
                }
            }
        }
    }

    /// The clients compare these strings literally, changing them breaks the flow silently.
    #[test]
    fn client_matched_response_fields_are_stable() {
        for (error, description, message) in [
            (verification_required_error(), "New device verification required", "new device verification required"),
            (invalid_otp_error(), "Invalid New Device OTP", "invalid new device otp"),
        ] {
            let expected = json!({
                "error": "device_error",
                "error_description": description,
                "ErrorModel": { "Message": message, "Object": "error" }
            });
            // An exact match also keeps out `TwoFactorProviders2`, which the clients check first.
            assert_eq!(serde_json::from_str::<serde_json::Value>(&error.to_string()).unwrap(), expected);
        }
    }

    #[test]
    fn stored_code_is_device_and_security_stamp_bound() {
        let device_id = DeviceId::from("device-1".to_owned());
        let mut sent = NewDeviceVerificationData::new("123456".into(), device_id.clone(), "security-stamp-1".into());
        let mut data = NewDeviceVerificationData::from_json(&sent.to_json()).expect("stored data must round trip");
        assert_eq!(data.token.as_deref(), Some("123456"));
        assert!(data.matches_device_and_stamp(&device_id, "security-stamp-1"));
        assert!(!data.matches_device_and_stamp(&DeviceId::from("device-2".to_owned()), "security-stamp-1"));
        assert!(!data.matches_device_and_stamp(&device_id, "security-stamp-2"));
        assert!(!data.is_expired(600));

        sent.token_sent -= TimeDelta::seconds(601);
        data = NewDeviceVerificationData::from_json(&sent.to_json()).unwrap();
        assert!(data.is_expired(600));
        assert!(!data.is_expired(PENDING_DEVICE_SECONDS));
    }

    #[test]
    fn resend_accepts_bitwarden_client_field_names() {
        for raw in [
            r#"{"Email":"user@example.com","MasterPasswordHash":"hash"}"#,
            r#"{"email":"user@example.com","masterPasswordHash":"hash"}"#,
            r#"{"Email":"user@example.com","MasterPasswordHash":null,"OTP":"654321"}"#,
        ] {
            let data: ResendNewDeviceOtpData = serde_json::from_str(raw).expect("client request must deserialize");
            assert_eq!(data.email, "user@example.com");
            assert!(data.master_password_hash.is_some() || data.otp.is_some());
        }
    }
}
