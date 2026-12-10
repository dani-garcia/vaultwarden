//! The Send controls policy (21) absorbs the legacy `Disable Send` (6) and `Send Options` (7) policies.
//! Like upstream, the three are kept in sync in both directions, so clients that only know the legacy
//! policies keep enforcing the same rules, and Sends are checked against all of them.
//!
//! https://github.com/bitwarden/server/tree/04a4d7548b07d18ab7327ddaae81a05fd893a820/src/Core/AdminConsole/OrganizationFeatures/Policies

use chrono::TimeDelta;
use diesel::prelude::*;
use email_address::EmailAddress;
use num_traits::FromPrimitive;
use serde::Deserialize;
use serde_json::Value;
use url::Host;

use super::{OrgPolicy, OrgPolicyType, SendOptionsPolicyData};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    db::{
        DbConn,
        models::{MembershipStatus, MembershipType, OrganizationId, Send, SendType, UserId},
        schema::{org_policies, organizations, users_organizations},
    },
    error::MapResult,
    http_client::get_valid_host,
};

const SEND_POLICIES: [i32; 3] =
    [OrgPolicyType::DisableSend as i32, OrgPolicyType::SendOptions as i32, OrgPolicyType::SendControls as i32];

// SendWhoCanAccessType. Specific people requires Sends with email verification.
const ACCESS_ANY: i32 = 0;
const ACCESS_PASSWORD: i32 = 1;
const ACCESS_SPECIFIC_PEOPLE: i32 = 2;

// https://github.com/bitwarden/server/blob/04a4d7548b07d18ab7327ddaae81a05fd893a820/src/Core/AdminConsole/Models/Data/Organizations/Policies/SendControlsPolicyData.cs
#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct SendControlsPolicyData {
    #[serde(alias = "DisableSend")]
    disable_send: bool,
    #[serde(alias = "DisableHideEmail")]
    disable_hide_email: bool,
    #[serde(alias = "WhoCanAccess")]
    who_can_access: Option<i32>,
    #[serde(alias = "AllowedDomains")]
    allowed_domains: Option<String>,
    #[serde(alias = "DeletionHours")]
    deletion_hours: Option<i32>,
    #[serde(alias = "AllowedSendTypes")]
    allowed_send_types: Option<Vec<i32>>,
}

impl SendControlsPolicyData {
    /// Validates the data an organization saves.
    fn parse(data: Option<&Value>) -> ApiResult<Self> {
        let data = match Option::<Self>::deserialize(data.unwrap_or(&Value::Null)) {
            Ok(data) => data.unwrap_or_default(),
            Err(e) => err!(format!("Invalid Send controls policy data: {e}")),
        };
        match data.who_can_access {
            None | Some(ACCESS_ANY | ACCESS_PASSWORD | ACCESS_SPECIFIC_PEOPLE) => (),
            Some(_) => err!("Invalid Send controls access type"),
        }
        // Upstream's `SendControlsSyncPolicyEvent.ValidateAsync`
        if data.allowed_domains.is_some() && data.who_can_access != Some(ACCESS_SPECIFIC_PEOPLE) {
            err!("Allowed domains can only be set when the required access type is set to specific people")
        }
        if data.deletion_hours.is_some_and(|hours| hours < 1) {
            err!("The maximum lifetime of a Send has to be at least one hour")
        }
        // Current clients may also list Item Sends (2), which can not be created here.
        if let Some(types) = &data.allowed_send_types
            && (types.iter().any(|t| !(0..=2).contains(t))
                || !types.iter().any(|t| *t == SendType::Text as i32 || *t == SendType::File as i32))
        {
            err!("The allowed Send types have to include Text or File")
        }
        Ok(data)
    }

    /// Merges the non-domain settings. The most restrictive access type wins
    /// (specific people > password > any).
    fn merge(&mut self, other: Self) {
        self.disable_send |= other.disable_send;
        self.disable_hide_email |= other.disable_hide_email;
        self.who_can_access = self.who_can_access.max(other.who_can_access);
        self.deletion_hours = match (self.deletion_hours, other.deletion_hours) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.allowed_send_types = match (self.allowed_send_types.take(), other.allowed_send_types) {
            (Some(a), Some(b)) => Some(a.into_iter().filter(|t| b.contains(t)).collect()),
            (a, b) => a.or(b),
        };
    }

    /// Checks the Send as it would be saved, like upstream's `SendValidationService`.
    fn check_send(&self, send: &Send, domain_lists: &[String]) -> EmptyResult {
        if self.disable_send {
            err!("Due to an Enterprise Policy, you are only able to delete an existing Send.")
        }
        if self.disable_hide_email && send.hide_email {
            err!(
                "Due to an Enterprise Policy, you are not allowed to hide your email address \
                  from recipients when creating or editing a Send."
            )
        }
        if self.who_can_access == Some(ACCESS_PASSWORD) && send.password_hash.is_none() {
            err!("Due to an Enterprise policy your Sends must be protected by password")
        }
        // Like upstream, the stored protection is checked rather than the auth type: access is granted on it
        if self.who_can_access == Some(ACCESS_SPECIFIC_PEOPLE) {
            let Some(emails) = send.emails.as_deref().filter(|emails| list_entries(emails).next().is_some()) else {
                err!("Due to an Enterprise policy your Sends must be protected by email verification")
            };
            for domains in domain_lists {
                if !all_emails_have_allowed_domains(emails, domains)? {
                    err!(format!(
                        "Due to an Enterprise policy your Sends must be protected by email verification \
                         and access granted only to the following domain(s): {domains}"
                    ))
                }
            }
        }
        if let Some(types) = &self.allowed_send_types
            && !types.contains(&send.atype)
        {
            let names: Vec<&str> = types
                .iter()
                .map(|t| match *t {
                    0 => "Text",
                    1 => "File",
                    _ => "Unknown",
                })
                .collect();
            err!(format!("Due to an Enterprise policy your Sends must be of the following types: {}", names.join(", ")))
        }
        // Upstream allows for up to a minute of skew between the deletion and the creation date.
        if let Some(hours) = self.deletion_hours
            && send.deletion_date - send.creation_date - TimeDelta::minutes(1) > TimeDelta::hours(i64::from(hours))
        {
            let (duration, unit) = if hours >= 24 {
                (hours / 24, "day")
            } else {
                (hours, "hour")
            };
            let plural = if duration > 1 {
                "s"
            } else {
                ""
            };
            err!(format!(
                "Due to an Enterprise policy your Sends must have deletion dates no more than {duration} {unit}{plural} from their creation dates"
            ))
        }
        Ok(())
    }
}

/// The entries of a comma-separated list, like `Split(",", TrimEntries | RemoveEmptyEntries)` upstream.
fn list_entries(list: &str) -> impl Iterator<Item = &str> {
    list.split(',').map(str::trim).filter(|entry| !entry.is_empty())
}

/// Checks DNS host syntax. Multi-label public suffixes such as `co.uk` also pass this check.
fn normalize_domain(domain: &str) -> Option<String> {
    // Host::parse decodes URL escapes. The policy expects a plain domain.
    if domain.contains(|c: char| c == '%' || c.is_whitespace() || c.is_control()) {
        return None;
    }
    match get_valid_host(domain.strip_suffix('.').unwrap_or(domain)).ok()? {
        Host::Domain(domain) if domain.contains('.') => Some(domain),
        _ => None,
    }
}

fn parse_allowed_domains(domains: &str) -> ApiResult<Vec<String>> {
    list_entries(domains)
        .map(|entry| {
            let Some(domain) = normalize_domain(entry) else {
                err!(format!("Invalid allowed Send domain: {entry:?}. Specify a DNS name with at least two labels."));
            };
            Ok(domain)
        })
        .collect()
}

/// Every recipient must match a domain or subdomain in this organization's list. An empty list
/// adds no domain restriction.
fn all_emails_have_allowed_domains(emails: &str, domains: &str) -> ApiResult<bool> {
    let domains = parse_allowed_domains(domains)?;
    if domains.is_empty() {
        return Ok(true);
    }
    for email in list_entries(emails) {
        let Some(email_domain) = email.parse::<EmailAddress>().ok().and_then(|email| normalize_domain(email.domain()))
        else {
            err!("Invalid email address format.")
        };
        if !domains.iter().any(|domain| {
            email_domain == *domain || email_domain.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.'))
        }) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether an enabled `Send Options` policy disables hiding the email. Unreadable data keeps the option on.
fn hide_email_disabled(policy: &OrgPolicy) -> bool {
    policy.enabled
        && serde_json::from_str::<Option<SendOptionsPolicyData>>(&policy.data).map_or_else(
            |_| {
                error!("Failed to deserialize SendOptionsPolicyData: {}", policy.data);
                true
            },
            |data| data.is_some_and(|d| d.disable_hide_email),
        )
}

/// The options of the legacy policies, as Send controls holds them. A disabled `Send Options` policy
/// counts as off, so a later save of Send controls does not switch its stored option back on.
fn legacy_send_options(policies: &[OrgPolicy]) -> (bool, bool) {
    let disable_send = policies.iter().any(|p| p.has_type(OrgPolicyType::DisableSend) && p.enabled);
    let disable_hide_email = policies.iter().any(|p| p.has_type(OrgPolicyType::SendOptions) && hide_email_disabled(p));
    (disable_send, disable_hide_email)
}

/// Mirrors a saved Send policy into the others, like upstream's `SendControlsSyncPolicyEvent`,
/// `DisableSendSyncPolicyEvent` and `SendOptionsSyncPolicyEvent`, and returns the policies to save.
/// `policies` are the organization's policies, including the saved one.
fn mirror_send_policies(saved: &OrgPolicy, policies: &[OrgPolicy]) -> ApiResult<Vec<OrgPolicy>> {
    let find_or_new = |policy_type| {
        policies
            .iter()
            .find(|p| p.has_type(policy_type))
            .cloned()
            .unwrap_or_else(|| OrgPolicy::new(saved.org_uuid.clone(), policy_type, false, String::from("null")))
    };

    if saved.has_type(OrgPolicyType::SendControls) {
        let data = saved.send_controls_data();
        let mut disable_send = find_or_new(OrgPolicyType::DisableSend);
        disable_send.enabled = saved.enabled && data.disable_send;
        let mut send_options = find_or_new(OrgPolicyType::SendOptions);
        send_options.enabled = saved.enabled && data.disable_hide_email;
        send_options.data = serde_json::to_string(&SendOptionsPolicyData {
            disable_hide_email: data.disable_hide_email,
        })?;
        return Ok(vec![disable_send, send_options]);
    }

    let mut controls = find_or_new(OrgPolicyType::SendControls);
    let mut data = controls.send_controls_data();
    (data.disable_send, data.disable_hide_email) = legacy_send_options(policies);
    // Turning a legacy policy off must not switch off the restrictions only Send controls has.
    controls.enabled |= data.disable_send || data.disable_hide_email;
    controls.data = serde_json::to_string(&data)?;
    Ok(vec![controls])
}

impl OrgPolicy {
    pub fn is_send_policy(policy_type: OrgPolicyType) -> bool {
        SEND_POLICIES.contains(&(policy_type as i32))
    }

    /// Stored data was validated when saved; data that can not be read blocks Sends instead of allowing them.
    fn send_controls_data(&self) -> SendControlsPolicyData {
        let data = serde_json::from_str::<Value>(&self.data).ok();
        data.and_then(|data| SendControlsPolicyData::parse(Some(&data)).ok()).unwrap_or_else(|| {
            error!("Invalid Send controls policy data, blocking Sends: {}", self.data);
            SendControlsPolicyData {
                disable_send: true,
                ..Default::default()
            }
        })
    }

    /// Validates the data of a Send policy before it is saved and returns the data to store.
    pub fn send_policy_data(
        policy_type: OrgPolicyType,
        enabled: bool,
        data: Option<Value>,
    ) -> ApiResult<Option<Value>> {
        match policy_type {
            OrgPolicyType::SendControls => {
                let data = SendControlsPolicyData::parse(data.as_ref())?;
                if let Some(domains) = &data.allowed_domains {
                    parse_allowed_domains(domains)?;
                }
                // Without mail, no Send with email verification can be created or accessed, so requiring
                // it would leave members unable to use Sends at all. Turning the policy off stays possible.
                if enabled && data.who_can_access == Some(ACCESS_SPECIFIC_PEOPLE) && !CONFIG.mail_enabled() {
                    err!("Email is disabled on this server, so Sends with email verification can't be required")
                }
                Ok(Some(serde_json::to_value(data)?))
            }
            OrgPolicyType::SendOptions => {
                if let Some(value) = &data
                    && let Err(e) = Option::<SendOptionsPolicyData>::deserialize(value)
                {
                    err!(format!("Invalid Send options policy data: {e}"))
                }
                Ok(data)
            }
            _ => Ok(data),
        }
    }

    /// Save mutually dependent Send policies in the caller's transaction.
    pub async fn save_send_policy(
        org_id: &OrganizationId,
        policy_type: OrgPolicyType,
        enabled: bool,
        data: String,
        conn: &DbConn,
    ) -> ApiResult<Self> {
        // Lock the organization before reading or writing any Send policy. The three entry points
        // otherwise take their policy locks in different orders and can mirror a stale snapshot.
        let _: () = db_run! { conn:
            sqlite {
                let updated: usize = diesel::update(organizations::table.find(org_id))
                    .set(organizations::name.eq(organizations::name))
                    .execute(conn)
                    .map_res("Error locking Send policies")?;
                if updated == 0 {
                    err!("Organization not found");
                }
                Ok::<_, crate::Error>(())
            }
            mysql {
                organizations::table.find(org_id).select(organizations::uuid).for_update()
                    .first::<OrganizationId>(conn).map(|_| ()).map_res("Error locking Send policies")
            }
            postgresql {
                organizations::table.find(org_id).select(organizations::uuid).for_no_key_update()
                    .first::<OrganizationId>(conn).map(|_| ()).map_res("Error locking Send policies")
            }
        }?;

        let mut policies = conn
            .run(move |conn| {
                org_policies::table
                    .filter(org_policies::org_uuid.eq(org_id))
                    .filter(org_policies::atype.eq_any(SEND_POLICIES))
                    .load::<Self>(conn)
            })
            .await?;
        let mut saved = policies.iter().position(|policy| policy.has_type(policy_type)).map_or_else(
            || Self::new(org_id.clone(), policy_type, enabled, String::new()),
            |i| policies.swap_remove(i),
        );
        saved.enabled = enabled;
        saved.data = data;
        saved.save(conn).await?;
        policies.push(saved.clone());
        for mut policy in mirror_send_policies(&saved, &policies)? {
            policy.save(conn).await?;
        }
        Ok(saved)
    }

    /// Upstream's `PolicyQuery`: until Send controls is saved, it is derived from the legacy policies, so the
    /// current policy editor shows what is enforced instead of turning it off on the next save.
    pub fn synthesize_send_controls(org_id: &OrganizationId, policies: &[Self]) -> Self {
        let (disable_send, disable_hide_email) = legacy_send_options(policies);
        let data = SendControlsPolicyData {
            disable_send,
            disable_hide_email,
            ..Default::default()
        };
        Self::new(
            org_id.clone(),
            OrgPolicyType::SendControls,
            disable_send || disable_hide_email,
            json!(data).to_string(),
        )
    }

    /// Enforces the Send policies of every organization in which the user is an accepted or confirmed
    /// member other than an Owner or Admin. Deleting a Send stays possible.
    pub async fn check_send(user_id: &UserId, send: &Send, conn: &DbConn) -> EmptyResult {
        let policies = conn
            .run(move |conn| {
                org_policies::table
                    .inner_join(users_organizations::table.on(users_organizations::org_uuid.eq(org_policies::org_uuid)))
                    .filter(users_organizations::user_uuid.eq(user_id))
                    .filter(
                        users_organizations::status
                            .eq_any([MembershipStatus::Accepted as i32, MembershipStatus::Confirmed as i32]),
                    )
                    // Owners and admins are exempt. The numbers of MembershipType are not its order.
                    .filter(users_organizations::atype.ne(MembershipType::Owner as i32))
                    .filter(users_organizations::atype.ne(MembershipType::Admin as i32))
                    .filter(org_policies::enabled.eq(true))
                    .filter(org_policies::atype.eq_any(SEND_POLICIES))
                    .select(org_policies::all_columns)
                    .load::<Self>(conn)
            })
            .await?;

        let mut controls = SendControlsPolicyData::default();
        let mut domain_lists = Vec::new();
        for policy in policies {
            match OrgPolicyType::from_i32(policy.atype) {
                Some(OrgPolicyType::DisableSend) => controls.disable_send = true,
                Some(OrgPolicyType::SendOptions) => controls.disable_hide_email |= hide_email_disabled(&policy),
                _ => {
                    let mut data = policy.send_controls_data();
                    // Keep the domain lists independent: every applicable organization must allow each recipient.
                    if data.who_can_access == Some(ACCESS_SPECIFIC_PEOPLE)
                        && let Some(domains) = data.allowed_domains.take()
                    {
                        domain_lists.push(domains);
                    }
                    controls.merge(data);
                }
            }
        }
        controls.check_send(send, &domain_lists)
    }
}
