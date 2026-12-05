//
// Web Headers and caching
//
use std::{collections::HashMap, env, fmt, io::Cursor, path::Path, str::FromStr};

use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use num_traits::ToPrimitive;
use tokio::{
    runtime::Handle,
    time::{Duration, sleep},
};

use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use rocket::{
    Data, Orbit, Request, Response, Rocket,
    fairing::{Fairing, Info, Kind},
    http::{ContentType, Header, HeaderMap, Method, Status},
    response::{self, Responder},
};

use crate::{
    CONFIG,
    config::{PathType, SUPPORTED_FEATURE_FLAGS},
};

pub struct AppHeaders();

#[rocket::async_trait]
impl Fairing for AppHeaders {
    fn info(&self) -> Info {
        Info {
            name: "Application Headers",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, req: &'r Request<'_>, res: &mut Response<'r>) {
        let req_uri_path = req.uri().path();

        // Check if this connection is an Upgrade/WebSocket connection and return early
        // We do not want add any extra headers, this could cause issues with reverse proxies or CloudFlare
        if res.upgrade("websocket").is_some() {
            res.remove_header("X-Frame-Options");
            res.remove_header("X-Content-Type-Options");
            res.remove_header("Permissions-Policy");
            return;
        }

        // NOTE: When modifying or adding security headers be sure to also update the diagnostic checks in `src/static/scripts/admin_diagnostics.js` in `checkSecurityHeaders`
        res.set_raw_header("Permissions-Policy", "accelerometer=(), ambient-light-sensor=(), autoplay=(), battery=(), camera=(), display-capture=(), document-domain=(), encrypted-media=(), execution-while-not-rendered=(), execution-while-out-of-viewport=(), fullscreen=(), geolocation=(), gyroscope=(), keyboard-map=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), screen-wake-lock=(), sync-xhr=(), usb=(), web-share=(), xr-spatial-tracking=()");
        res.set_raw_header("Referrer-Policy", "same-origin");
        res.set_raw_header("X-Content-Type-Options", "nosniff");
        res.set_raw_header("X-Robots-Tag", "noindex, nofollow");

        // Obsolete in modern browsers, unsafe (XS-Leak), and largely replaced by CSP
        res.set_raw_header("X-XSS-Protection", "0");

        // The `Cross-Origin-Resource-Policy` header should not be set on images or on the `icon_external` route.
        // Otherwise some clients, like the Bitwarden Desktop, will fail to download the icons
        let mut is_image = true;
        if !(res.headers().get_one("Content-Type").is_some_and(|v| v.starts_with("image/"))
            || req.route().is_some_and(|v| v.name.as_deref() == Some("icon_external")))
        {
            is_image = false;
            res.set_raw_header("Cross-Origin-Resource-Policy", "same-origin");
        }

        // Do not send the Content-Security-Policy (CSP) Header and X-Frame-Options for the *-connector.html files.
        // This can cause issues when some MFA requests needs to open a popup or page within the clients like WebAuthn, or Duo.
        // This is the same behavior as upstream Bitwarden.
        if req_uri_path.ends_with("connector.html") {
            // It looks like this header get's set somewhere else also, make sure this is not sent for these files, it will cause MFA issues.
            res.remove_header("X-Frame-Options");
        } else {
            let csp = if is_image {
                // Prevent scripts, frames, objects, etc., from loading with images, mainly for SVG images, since these could contain JavaScript and other unsafe items.
                // Even though we sanitize SVG images before storing and viewing them, it's better to prevent allowing these elements.
                String::from(
                    "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'none'; frame-src 'none'; object-src 'none",
                )
            } else {
                // # Frame Ancestors:
                // Chrome Web Store: https://chrome.google.com/webstore/detail/bitwarden-free-password-m/nngceckbapebfimnlniiiahkandclblb
                // Edge Add-ons: https://microsoftedge.microsoft.com/addons/detail/bitwarden-free-password/jbkfoedolllekgbhcbcoahefnbanhhlh?hl=en-US
                // Firefox Browser Add-ons: https://addons.mozilla.org/en-US/firefox/addon/bitwarden-password-manager/
                // # img/child/frame src:
                // Have I Been Pwned to allow those calls to work.
                // # Connect src:
                // Leaked Passwords check: api.pwnedpasswords.com
                // 2FA/MFA Site check: api.2fa.directory
                // # Mail Relay: https://bitwarden.com/blog/add-privacy-and-security-using-email-aliases-with-bitwarden/
                // app.simplelogin.io, app.addy.io, api.fastmail.com, api.forwardemail.net
                format!(
                    "default-src 'none'; \
                    font-src 'self'; \
                    manifest-src 'self'; \
                    base-uri 'self'; \
                    form-action 'self'; \
                    media-src 'self'; \
                    object-src 'self' blob:; \
                    script-src 'self' 'wasm-unsafe-eval'; \
                    style-src 'self' 'unsafe-inline'; \
                    child-src 'self' https://*.duosecurity.com https://*.duofederal.com; \
                    frame-src 'self' https://*.duosecurity.com https://*.duofederal.com; \
                    frame-ancestors 'self' \
                    chrome-extension://nngceckbapebfimnlniiiahkandclblb \
                    chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh \
                    moz-extension://* \
                    {allowed_iframe_ancestors}; \
                    img-src 'self' data: \
                    https://haveibeenpwned.com \
                    {icon_service_csp}; \
                    connect-src 'self' \
                    https://api.pwnedpasswords.com \
                    https://api.2fa.directory \
                    https://app.simplelogin.io/api/ \
                    https://app.addy.io/api/ \
                    https://api.fastmail.com/ \
                    https://api.forwardemail.net \
                    {allowed_connect_src};\
                    ",
                    icon_service_csp = CONFIG._icon_service_csp(),
                    allowed_iframe_ancestors = CONFIG.allowed_iframe_ancestors(),
                    allowed_connect_src = CONFIG.allowed_connect_src(),
                )
            };

            res.set_raw_header("Content-Security-Policy", csp);
            res.set_raw_header("X-Frame-Options", "SAMEORIGIN");
        }

        // Disable cache unless otherwise specified
        if !res.headers().contains("cache-control") {
            res.set_raw_header("Cache-Control", "no-cache, no-store, max-age=0");
        }
    }
}

pub struct Cors();

impl Cors {
    fn get_header(headers: &HeaderMap<'_>, name: &str) -> String {
        headers.get_one(name).map_or_default(ToOwned::to_owned)
    }

    // Check a request's `Origin` header against the list of allowed origins.
    // If a match exists, return it. Otherwise, return None.
    fn get_allowed_origin(headers: &HeaderMap<'_>, allow_sso: bool) -> Option<String> {
        let origin = Self::get_header(headers, "Origin");
        let safari_extension_origin = "file://";
        let desktop_custom_file_origin = "bw-desktop-file://bundle";

        if origin == CONFIG.domain_origin()
            || origin == safari_extension_origin
            || origin == desktop_custom_file_origin
            || (allow_sso && CONFIG.sso_enabled() && origin == CONFIG.sso_authority())
        {
            Some(origin)
        } else {
            None
        }
    }
}

#[rocket::async_trait]
impl Fairing for Cors {
    fn info(&self) -> Info {
        Info {
            name: "Cors",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        let req_headers = request.headers();
        // The admin panel authenticates with a cookie, so the SSO provider's pages must not reach it
        let allow_sso = !request.uri().path().as_str().starts_with(&format!("{}/admin", CONFIG.domain_path()));

        if let Some(origin) = Self::get_allowed_origin(req_headers, allow_sso) {
            response.set_header(Header::new("Access-Control-Allow-Origin", origin));
        }

        // Preflight request
        if request.method() == Method::Options {
            let req_allow_headers = Self::get_header(req_headers, "Access-Control-Request-Headers");
            let req_allow_method = Self::get_header(req_headers, "Access-Control-Request-Method");

            response.set_header(Header::new("Access-Control-Allow-Methods", req_allow_method));
            response.set_header(Header::new("Access-Control-Allow-Headers", req_allow_headers));
            response.set_header(Header::new("Access-Control-Allow-Credentials", "true"));
            response.set_status(Status::Ok);
            response.set_header(ContentType::Plain);
            response.set_sized_body(Some(0), Cursor::new(""));
        }
    }
}

pub struct Cached<R> {
    response: R,
    is_immutable: bool,
    ttl: u32,
}

impl<R> Cached<R> {
    pub fn long(response: R, is_immutable: bool) -> Self {
        Self {
            response,
            is_immutable,
            ttl: 604_800, // 7 days
        }
    }

    pub fn short(response: R, is_immutable: bool) -> Self {
        Self {
            response,
            is_immutable,
            ttl: 600, // 10 minutes
        }
    }

    pub fn ttl(response: R, ttl: u32, is_immutable: bool) -> Self {
        Self {
            response,
            is_immutable,
            ttl,
        }
    }
}

impl<'r, R: 'r + Responder<'r, 'static> + Send> Responder<'r, 'static> for Cached<R> {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        let mut res = self.response.respond_to(request)?;

        let cache_control_header = if self.is_immutable {
            format!("public, immutable, max-age={}", self.ttl)
        } else {
            format!("public, max-age={}", self.ttl)
        };
        res.set_raw_header("Cache-Control", cache_control_header);

        let time_now = Local::now();
        let expiry_time = time_now + chrono::TimeDelta::try_seconds(self.ttl.into()).unwrap();
        res.set_raw_header("Expires", format_datetime_http(&expiry_time));
        Ok(res)
    }
}

pub struct EtagCached<R> {
    response: R,
    content_type: ContentType,
    etag: String,
}

impl<R> EtagCached<R> {
    /// An `etag` response should always be quoted
    pub fn new(response: R, content_type: ContentType, etag: &str) -> Self {
        Self {
            response,
            content_type,
            etag: format!("\"{etag}\""),
        }
    }
}

impl<'r, R: 'r + Responder<'r, 'static> + Send> Responder<'r, 'static> for EtagCached<R> {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        // Check and validate a `If-None-Match` ETag header
        // Multiple tags could be returned for the same URI if the browser has multiple versions cached
        // Also, weak tags are prefixed with `W/`, but ETags are always weak, so just strip it too before comparing
        let etag_matches = request
            .headers()
            .get_one("If-None-Match")
            .is_some_and(|v| v.split(',').any(|t| t.trim().trim_start_matches("W/") == self.etag));

        let mut res = if etag_matches {
            Response::build().status(Status::NotModified).ok()?
        } else {
            self.response.respond_to(request)?
        };

        // Both 200 (OK) and 304 (Not Modified) need to return the Content-Type Etag and Cache-Control
        res.set_header(self.content_type);
        res.set_raw_header("Etag", self.etag);
        res.set_raw_header("Cache-Control", "public, no-cache");
        Ok(res)
    }
}

// Log all the routes from the main paths list, and the attachments endpoint
// Effectively ignores, any static file route, and the alive endpoint
const LOGGED_ROUTES: [&str; 7] = ["/api", "/admin", "/identity", "/icons", "/attachments", "/events", "/notifications"];

const MAX_LOGGED_QUERY_BYTES: usize = 100;

// Query values can hold secrets, like the access code of a login request, so we don't log them
fn redact_query_values(query: &str) -> String {
    query
        .split('&')
        .map(|param| match param.split_once('=') {
            Some((name, _)) => format!("{name}=…"),
            None => param.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

// When extra is true, we ignore the whitelist above and also print the mounts
pub struct BetterLogging {
    extra: bool,
    log_requests: bool,
    log_response: bool,
    domain_path: String,
}

impl BetterLogging {
    pub fn new(extra: bool, domain_path: &str) -> Self {
        Self {
            extra,
            log_requests: log_enabled!(target: "request", log::Level::Info),
            log_response: log_enabled!(target: "response", log::Level::Info),
            domain_path: rocket::http::RawStr::new(&domain_path).percent_decode_lossy().into_owned(),
        }
    }

    fn log_path<'p>(&self, method: Method, path: &'p rocket::http::RawStr) -> Option<std::borrow::Cow<'p, str>> {
        if !self.extra && method == Method::Options {
            return None;
        }
        let path = path.percent_decode_lossy();
        if self.extra {
            return Some(path);
        }
        let subpath = path.strip_prefix(&self.domain_path).unwrap_or(&path);
        LOGGED_ROUTES.iter().any(|r| subpath.starts_with(r)).then_some(path)
    }
}

#[rocket::async_trait]
impl Fairing for BetterLogging {
    fn info(&self) -> Info {
        let mut kind = Kind::Liftoff;
        if self.log_requests {
            kind = kind | Kind::Request;
        }
        if self.log_response {
            kind = kind | Kind::Response;
        }
        Info {
            name: "Better Logging",
            kind,
        }
    }

    async fn on_liftoff(&self, rocket: &Rocket<Orbit>) {
        if self.extra {
            info!(target: "routes", "Routes loaded:");
            let mut routes: Vec<_> = rocket.routes().collect();
            routes.sort_by_key(|r| r.uri.path());
            for route in routes {
                if route.rank < 0 {
                    info!(target: "routes", "{:<6} {}", route.method, route.uri);
                } else {
                    info!(target: "routes", "{:<6} {} [{}]", route.method, route.uri, route.rank);
                }
            }
        }

        let config = rocket.config();
        let scheme = if config.tls_enabled() {
            "https"
        } else {
            "http"
        };
        let addr = format!("{scheme}://{}:{}", config.address, config.port);
        info!(target: "start", "Rocket has launched from {addr}");
    }

    async fn on_request(&self, request: &mut Request<'_>, _data: &mut Data<'_>) {
        let uri = request.uri();
        let method = request.method();
        let Some(path) = self.log_path(method, uri.path().raw()) else {
            return;
        };
        match uri.query() {
            Some(q) => {
                let query = redact_query_values(q.as_str());
                let query = &query[..query.floor_char_boundary(MAX_LOGGED_QUERY_BYTES)];
                info!(target: "request", "{method} {}?{}", path.escape_debug(), query.escape_debug());
            }
            None => info!(target: "request", "{method} {}", path.escape_debug()),
        }
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        if self.log_path(request.method(), request.uri().path().raw()).is_none() {
            return;
        }
        let status = response.status();
        match request.route() {
            Some(r) => info!(target: "response", "{r} => {status}"),
            None => info!(target: "response", "{status}"),
        }
    }
}

pub fn get_display_size(size: i64) -> String {
    const UNITS: [&str; 6] = ["bytes", "KB", "MB", "GB", "TB", "PB"];

    // If we're somehow too big for a f64, just return the size in bytes
    let Some(mut size) = size.to_f64() else {
        return format!("{size} bytes");
    };

    let mut unit_counter = 0;

    loop {
        if size > 1024. && unit_counter < UNITS.len() - 1 {
            size /= 1024.;
            unit_counter += 1;
        } else {
            break;
        }
    }

    format!("{size:.2} {}", UNITS[unit_counter])
}

pub fn get_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

//
// String util methods
//
#[inline]
pub fn upcase_first(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_default(|f| f.to_uppercase().collect::<String>() + c.as_str())
}

#[inline]
pub fn lcase_first(mut s: String) -> String {
    // get_mut(0..1) is None if empty or if the first char is multi-byte
    if let Some(first) = s.get_mut(0..1) {
        first.make_ascii_lowercase();
    } else if let Some(c) = s.chars().next() {
        let lc: String = c.to_lowercase().collect();
        s.replace_range(..c.len_utf8(), &lc);
    }
    s
}

pub fn try_parse_string<S, T>(string: Option<S>) -> Option<T>
where
    S: AsRef<str>,
    T: FromStr,
{
    string.and_then(|s| s.as_ref().parse::<T>().ok())
}

//
// Env methods
//
pub fn get_env_str_value(key: &str) -> Option<String> {
    let key_file = format!("{key}_FILE");
    let value_from_env = env::var(key);
    let value_file = env::var(&key_file);

    match (value_from_env, value_file) {
        (Ok(_), Ok(_)) => panic!("You should not define both {key} and {key_file}!"),
        (Ok(v_env), Err(_)) => Some(v_env),
        (Err(_), Ok(v_file)) => match std::fs::read_to_string(v_file) {
            Ok(content) => Some(content.trim().to_owned()),
            Err(e) => panic!("Failed to load {key}: {e:?}"),
        },
        _ => None,
    }
}

pub static INVALID_ENV_VARS: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

pub fn get_env<V>(key: &'static str) -> Option<V>
where
    V: FromStr,
{
    let value = get_env_str_value(key);
    let value_is_some = value.is_some();
    let parsed: Option<V> = try_parse_string(value);
    if parsed.is_none() && value_is_some {
        println!("[ERROR] `{key}` contains an invalid value for its type and is ignored, the default is used instead.");
        INVALID_ENV_VARS.lock().unwrap().push(key);
    }
    parsed
}

pub fn get_env_bool(key: &'static str) -> Option<bool> {
    const TRUE_VALUES: &[&str] = &["true", "t", "yes", "y", "1"];
    const FALSE_VALUES: &[&str] = &["false", "f", "no", "n", "0"];

    let val = get_env_str_value(key)?;
    if TRUE_VALUES.iter().any(|v| val.eq_ignore_ascii_case(v)) {
        Some(true)
    } else if FALSE_VALUES.iter().any(|v| val.eq_ignore_ascii_case(v)) {
        Some(false)
    } else {
        println!("[ERROR] `{key}` contains an invalid boolean value and is ignored, the default is used instead.");
        INVALID_ENV_VARS.lock().unwrap().push(key);
        None
    }
}

//
// Date util methods
//

/// Formats a UTC-offset `NaiveDateTime` in the format used by Bitwarden API
/// responses with "date" fields (`CreationDate`, `RevisionDate`, etc.).
pub fn format_date(dt: &NaiveDateTime) -> String {
    dt.and_utc().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Validates and formats a RFC3339 timestamp
/// If parsing fails it will return the start of the unix datetime
pub fn validate_and_format_date(dt: &str) -> String {
    match DateTime::parse_from_rfc3339(dt) {
        Ok(dt) => dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        _ => String::from("1970-01-01T00:00:00.000000Z"),
    }
}

/// Formats a `DateTime<Local>` using the specified format string.
///
/// For a `DateTime<Local>`, the `%Z` specifier normally formats as the
/// time zone's UTC offset (e.g., `+00:00`). In this function, if the
/// `TZ` environment variable is set, then `%Z` instead formats as the
/// abbreviation for that time zone (e.g., `UTC`).
pub fn format_datetime_local(dt: &DateTime<Local>, fmt: &str) -> String {
    // Try parsing the `TZ` environment variable to enable formatting `%Z` as
    // a time zone abbreviation.
    if let Ok(tz) = env::var("TZ")
        && let Ok(tz) = tz.parse::<chrono_tz::Tz>()
    {
        return dt.with_timezone(&tz).format(fmt).to_string();
    }

    // Otherwise, fall back to formatting `%Z` as a UTC offset.
    dt.format(fmt).to_string()
}

/// Formats a UTC-offset `NaiveDateTime` as a datetime in the local time zone.
///
/// This function basically converts the `NaiveDateTime` to a `DateTime<Local>`,
/// and then calls [format_datetime_local](crate::util::format_datetime_local).
pub fn format_naive_datetime_local(dt: &NaiveDateTime, fmt: &str) -> String {
    format_datetime_local(&Local.from_utc_datetime(dt), fmt)
}

/// Formats a `DateTime<Local>` as required for HTTP
///
/// https://httpwg.org/specs/rfc7231.html#http.date
pub fn format_datetime_http(dt: &DateTime<Local>) -> String {
    let expiry_time = DateTime::<chrono::Utc>::from_naive_utc_and_offset(dt.naive_utc(), chrono::Utc);

    // HACK: HTTP expects the date to always be GMT (UTC) rather than giving an
    // offset (which would always be 0 in UTC anyway)
    expiry_time.to_rfc2822().replace("+0000", "GMT")
}

pub fn parse_date(date: &str) -> Option<NaiveDateTime> {
    DateTime::parse_from_rfc3339(date).ok().map(|dt| dt.naive_utc())
}

/// Returns true or false if an email address is valid or not
///
/// Some extra checks instead of only using email_address
/// This prevents from weird email formats still excepted but in the end invalid
pub fn is_valid_email(email: &str) -> bool {
    let Ok(email) = email_address::EmailAddress::from_str(email) else {
        return false;
    };
    let Ok(email_url) = url::Url::parse(&format!("https://{}", email.domain())) else {
        return false;
    };
    email_url.domain().is_some() && email_url.path() == "/" && email_url.query().is_none()
}

/// Returns whether the value has the form of an encrypted string, like upstream's `EncryptedStringAttribute`:
/// `<type>.<piece>|<piece>...` with a known encryption type, its number of base64 pieces, and the fixed decoded
/// lengths of the IV (16 bytes) and the MAC (32 bytes). Without a type it is the legacy `iv|ct[|mac]` format.
pub fn is_valid_enc_string(value: &str) -> bool {
    const IV: Option<usize> = Some(16);
    const MAC: Option<usize> = Some(32);
    const ANY: Option<usize> = None;

    let (pieces, rest): (&[Option<usize>], &str) = match value.split_once('.') {
        Some((header, rest)) => match header.parse::<u8>() {
            // AesCbc256_B64
            Ok(0) => (&[IV, ANY], rest),
            // AesCbc256_HmacSha256_B64
            Ok(2) => (&[IV, ANY, MAC], rest),
            // Rsa2048_OaepSha256_B64, Rsa2048_OaepSha1_B64, and type 7: a CBOR encoded Encrypt0 message
            Ok(3 | 4 | 7) => (&[ANY], rest),
            // Rsa2048_OaepSha256_HmacSha256_B64, Rsa2048_OaepSha1_HmacSha256_B64
            Ok(5 | 6) => (&[ANY, ANY], rest),
            _ => return false,
        },
        None if value.matches('|').count() == 2 => (&[IV, ANY, MAC], value),
        None => (&[IV, ANY], value),
    };

    let parts: Vec<&str> = rest.split('|').collect();
    parts.len() == pieces.len() && parts.iter().zip(pieces).all(|(part, len)| is_valid_base64_piece(part, *len))
}

/// Base64 with padding and, like upstream, any value for the unused bits of the last character.
fn is_valid_base64_piece(piece: &str, decoded_len: Option<usize>) -> bool {
    let bytes = piece.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return false;
    }
    bytes[..bytes.len() - padding].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
        && decoded_len.is_none_or(|len| bytes.len() / 4 * 3 - padding == len)
}

//
// Deployment environment methods
//

/// Returns true if the program is running in Docker, Podman or Kubernetes.
#[must_use]
pub fn is_running_in_container() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || Path::new("/run/secrets/kubernetes.io").exists()
        || Path::new("/var/run/secrets/kubernetes.io").exists()
}

/// Simple check to determine on which container base image vaultwarden is running.
/// We build images based upon Debian or Alpine, so these we check here.
pub fn container_base_image() -> &'static str {
    if Path::new("/etc/debian_version").exists() {
        "Debian"
    } else if Path::new("/etc/alpine-release").exists() {
        "Alpine"
    } else {
        "Unknown"
    }
}

#[derive(Deserialize)]
struct WebVaultVersion {
    version: String,
}

pub fn get_active_web_release() -> String {
    let version_files = [
        format!("{}/vw-version.json", CONFIG.web_vault_folder()),
        format!("{}/version.json", CONFIG.web_vault_folder()),
    ];

    for version_file in version_files {
        if let Ok(version_str) = std::fs::read_to_string(&version_file)
            && let Ok(version) = serde_json::from_str::<WebVaultVersion>(&version_str)
        {
            return String::from(version.version.trim_start_matches('v'));
        }
    }

    String::from("Version file missing")
}

//
// Deserialization methods
//
pub type JsonMap = serde_json::Map<String, Value>;

#[derive(Serialize, Deserialize)]
pub struct LowerCase<T: DeserializeOwned> {
    #[serde(deserialize_with = "lowercase_deserialize")]
    #[serde(flatten)]
    pub data: T,
}

impl Default for LowerCase<Value> {
    fn default() -> Self {
        Self {
            data: Value::Null,
        }
    }
}

// https://github.com/serde-rs/serde/issues/586
pub fn lowercase_deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: DeserializeOwned,
    D: Deserializer<'de>,
{
    let d = deserializer.deserialize_any(LowerCaseVisitor)?;
    T::deserialize(d).map_err(de::Error::custom)
}

struct LowerCaseVisitor;

impl<'de> Visitor<'de> for LowerCaseVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object or an array")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut result_map = JsonMap::new();

        while let Some((key, value)) = map.next_entry()? {
            result_map.insert(process_json_key(key), convert_json_key_lcase_first(value));
        }

        Ok(Value::Object(result_map))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut result_seq = Vec::<Value>::new();

        while let Some(value) = seq.next_element()? {
            result_seq.push(convert_json_key_lcase_first(value));
        }

        Ok(Value::Array(result_seq))
    }
}

// Inner function to handle a special case for the 'ssn' key.
// This key is part of the Identity Cipher (Social Security Number)
fn process_json_key(mut key: String) -> String {
    if key.eq_ignore_ascii_case("ssn") {
        key.make_ascii_lowercase();
        key
    } else {
        lcase_first(key)
    }
}

pub fn deser_opt_nonempty_str<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: From<String>,
{
    use serde::Deserialize;
    Ok(Option::<String>::deserialize(deserializer)?.filter(|s| !s.is_empty()).map(T::from))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum NumberOrString {
    Number(i64),
    String(String),
}

impl NumberOrString {
    pub fn into_string(self) -> String {
        match self {
            Self::Number(n) => n.to_string(),
            Self::String(s) => s,
        }
    }

    #[expect(clippy::wrong_self_convention)]
    pub fn into_i32(&self) -> Result<i32, crate::Error> {
        use std::num::ParseIntError as PIE;
        match self {
            Self::Number(n) => {
                if let Ok(n) = i32::try_from(*n) {
                    Ok(n)
                } else {
                    err!("Number does not fit in i32")
                }
            }
            Self::String(s) => s.parse().map_err(|e: PIE| crate::Error::new("Can't convert to number", e.to_string())),
        }
    }

    #[expect(clippy::wrong_self_convention)]
    pub fn into_i64(&self) -> Result<i64, crate::Error> {
        use std::num::ParseIntError as PIE;
        match self {
            Self::Number(n) => Ok(*n),
            Self::String(s) => s.parse().map_err(|e: PIE| crate::Error::new("Can't convert to number", e.to_string())),
        }
    }
}

//
// Retry methods
//

pub fn retry<F, T, E>(mut func: F, max_tries: u32) -> Result<T, E>
where
    F: FnMut() -> Result<T, E>,
{
    let mut tries = 0;

    loop {
        match func() {
            ok @ Ok(_) => return ok,
            err @ Err(_) => {
                tries += 1;

                if tries >= max_tries {
                    return err;
                }
                Handle::current().block_on(sleep(Duration::from_millis(500)));
            }
        }
    }
}

pub async fn retry_db<F, T, E>(mut func: F, max_tries: u32) -> Result<T, E>
where
    F: FnMut() -> Result<T, E>,
    E: std::error::Error,
{
    let mut tries = 0;

    loop {
        match func() {
            ok @ Ok(_) => return ok,
            Err(e) => {
                tries += 1;

                if tries >= max_tries && max_tries > 0 {
                    return Err(e);
                }

                warn!("Can't connect to database, retrying: {e:?}");

                sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

pub fn convert_json_key_lcase_first(src_json: Value) -> Value {
    match src_json {
        Value::Array(mut elm) => {
            for obj in &mut elm {
                *obj = convert_json_key_lcase_first(obj.take());
            }
            Value::Array(elm)
        }

        Value::Object(obj) => {
            let mut json_map = JsonMap::new();
            for (key, value) in obj {
                json_map.insert(process_json_key(key), convert_json_key_lcase_first(value));
            }
            Value::Object(json_map)
        }
        value => value,
    }
}

pub enum FeatureFlagFilter {
    ValidOnly,
    InvalidOnly,
}

/// Parses the experimental client feature flags string into a HashMap.
pub fn parse_experimental_client_feature_flags(
    experimental_client_feature_flags: &str,
    filter_mode: &FeatureFlagFilter,
) -> HashMap<String, bool> {
    experimental_client_feature_flags
        .split(',')
        .map(str::trim)
        .filter(|flag| !flag.is_empty())
        .filter(|flag| match filter_mode {
            FeatureFlagFilter::ValidOnly => SUPPORTED_FEATURE_FLAGS.contains(flag),
            FeatureFlagFilter::InvalidOnly => !SUPPORTED_FEATURE_FLAGS.contains(flag),
        })
        .map(|flag| (flag.to_owned(), true))
        .collect()
}

/// TODO: This is extracted from IpAddr::is_global, which is unstable:
/// https://doc.rust-lang.org/nightly/std/net/enum.IpAddr.html#method.is_global
/// Remove once https://github.com/rust-lang/rust/issues/27709 is merged
// #[expect(clippy::nonminimal_bool, reason = "Mostly copy/paste from std, keep as-is")]
#[expect(clippy::decimal_bitwise_operands, reason = "Mostly copy/paste from std, keep as-is")]
#[cfg(any(not(feature = "unstable"), test))]
pub fn is_global_hardcoded(ip: core::net::IpAddr) -> bool {
    match ip {
        core::net::IpAddr::V4(ip) => {
            !(ip.octets()[0] == 0 // "This network"
            || ip.is_private()
            || (ip.octets()[0] == 100 && (ip.octets()[1] & 0b1100_0000 == 0b0100_0000)) // ip.is_shared()
            || ip.is_loopback()
            || ip.is_link_local()
            // addresses reserved for future protocols (`192.0.0.0/24`)
            // .9 and .10 are documented as globally reachable so they're excluded
            || (
                ip.octets()[0] == 192 && ip.octets()[1] == 0 && ip.octets()[2] == 0
                && ip.octets()[3] != 9 && ip.octets()[3] != 10
            )
            // 6a44-relay anycast address (`192.88.99.2/32`)
            || matches!(ip.octets(), [192, 88, 99, 2])
            || ip.is_documentation()
            || (ip.octets()[0] == 198 && (ip.octets()[1] & 0xfe) == 18) // ip.is_benchmarking()
            || (ip.octets()[0] & 240 == 240 && !ip.is_broadcast()) // ip.is_reserved()
            || ip.is_broadcast())
        }
        core::net::IpAddr::V6(ip) => {
            !(ip.is_unspecified()
            || ip.is_loopback()
            // IPv4-mapped Address (`::ffff:0:0/96`)
            || matches!(ip.segments(), [0, 0, 0, 0, 0, 0xffff, _, _])
            // IPv4-IPv6 Translat. (`64:ff9b:1::/48`)
            || matches!(ip.segments(), [0x64, 0xff9b, 1, _, _, _, _, _])
            // Discard-Only Address Block (`100::/64`)
            || matches!(ip.segments(), [0x100, 0, 0, 0, _, _, _, _])
            // Dummy IPv6 Prefix (100:0:0:1::/64)
            || matches!(ip.segments(), [0x100, 0, 0, 1, _, _, _, _])
            // IETF Protocol Assignments (`2001::/23`)
            || (matches!(ip.segments(), [0x2001, b, _, _, _, _, _, _] if b < 0x200)
                && !(
                    // Port Control Protocol Anycast (`2001:1::1`)
                    u128::from_be_bytes(ip.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0001
                    // Traversal Using Relays around NAT Anycast (`2001:1::2`)
                    || u128::from_be_bytes(ip.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0002
                    // DNS-SD Service Registration Protocol Anycast (`2001:1::3`)
                    || u128::from_be_bytes(ip.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0003
                    // AMT (`2001:3::/32`)
                    || matches!(ip.segments(), [0x2001, 3, _, _, _, _, _, _])
                    // AS112-v6 (`2001:4:112::/48`)
                    || matches!(ip.segments(), [0x2001, 4, 0x112, _, _, _, _, _])
                    // ORCHIDv2 (`2001:20::/28`)
                    // Drone Remote ID Protocol Entity Tags (DETs) Prefix (`2001:30::/28`)`
                    || matches!(ip.segments(), [0x2001, b, _, _, _, _, _, _] if (0x20..=0x3F).contains(&b))
                ))
            // 6to4 (`2002::/16`) – it's not explicitly documented as globally reachable,
            // IANA says N/A.
            || matches!(ip.segments(), [0x2002, _, _, _, _, _, _, _])
            || matches!(ip.segments(), [0x2001, 0xdb8, ..] | [0x3fff, 0..=0x0fff, ..]) // ip.is_documentation()
            // Segment Routing (SRv6) SIDs (`5f00::/16`)
            || matches!(ip.segments(), [0x5f00, ..])
            || ip.is_unique_local()
            || ip.is_unicast_link_local())
        }
    }
}

#[cfg(not(feature = "unstable"))]
pub use is_global_hardcoded as is_global;

#[cfg(feature = "unstable")]
#[inline(always)]
pub fn is_global(ip: std::net::IpAddr) -> bool {
    ip.is_global()
}

/// Saves a Rocket temporary file to the OpenDAL Operator at the given path.
pub async fn save_temp_file(
    path_type: &PathType,
    path: &str,
    temp_file: rocket::fs::TempFile<'_>,
    overwrite: bool,
) -> Result<(), crate::Error> {
    use futures::AsyncWriteExt as _;
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    let operator = CONFIG.opendal_operator_for_path_type(path_type)?;

    let mut read_stream = temp_file.open().await?.compat();
    let mut writer = operator.writer_with(path).if_not_exists(!overwrite).await?.into_futures_async_write();
    futures::io::copy(&mut read_stream, &mut writer).await?;
    writer.close().await?;

    Ok(())
}

/// Whether `value` has the form of an RSA-encrypted string (types 3 to 6), the form of the account recovery key: the
/// type and its number of `|` pieces like the clients' `UnsignedSharedKey` parser, and each piece canonical, padded
/// base64, which is what the clients send.
///
/// Ref: <https://github.com/bitwarden/sdk-internal/blob/6238472451e4fa7b5c592b4b24a84e950a258957/crates/bitwarden-crypto/src/enc_string/asymmetric.rs#L85-L119>
pub fn is_valid_rsa_encrypted_string(value: &str) -> bool {
    let (pieces, rest) = match value.split_once('.') {
        Some(("3" | "4", rest)) => (1, rest),
        Some(("5" | "6", rest)) => (2, rest),
        _ => return false,
    };
    let parts: Vec<&str> = rest.split('|').collect();
    parts.len() == pieces
        && parts.iter().all(|part| !part.is_empty() && data_encoding::BASE64.decode(part.as_bytes()).is_ok())
}

/// Whether `value` has the form of a key wrapped by a symmetric key: AES-CBC-HMAC (type 2, a 16-byte IV, the
/// ciphertext and a 32-byte MAC) or COSE (type 7, one piece), each piece canonical, padded base64.
///
/// Ref: <https://github.com/bitwarden/server/blob/341acc9d3d8988cec8fe05debfa6d557cf5ab749/src/Core/Utilities/EncryptedStringAttribute.cs#L19-L29>
pub fn is_valid_symmetric_encrypted_string(value: &str) -> bool {
    let (lengths, rest): (&[Option<usize>], &str) = match value.split_once('.') {
        Some(("2", rest)) => (&[Some(16), None, Some(32)], rest),
        Some(("7", rest)) => (&[None], rest),
        _ => return false,
    };
    let parts: Vec<&str> = rest.split('|').collect();
    parts.len() == lengths.len()
        && parts.iter().zip(lengths).all(|(part, length)| {
            data_encoding::BASE64
                .decode(part.as_bytes())
                .is_ok_and(|bytes| !bytes.is_empty() && length.is_none_or(|length| bytes.len() == length))
        })
}

/// These are some tests to check that the implementations match
/// The IPv4 can be all checked in 30 seconds or so and they are correct as of nightly 2023-07-17
/// The IPV6 can't be checked in a reasonable time, so we check over a hundred billion random ones, so far correct
/// Note that the is_global implementation is subject to change as new IP RFCs are created
///
/// To run while showing progress output:
/// cargo +nightly test --release --features sqlite,unstable -- --nocapture --ignored
#[cfg(test)]
#[cfg(feature = "unstable")]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    #[ignore = "exhaustive IPv4 check is too slow for the regular test suite"]
    fn test_ipv4_global() {
        for a in 0..=u8::MAX {
            println!("Iter: {a}/255");
            for b in 0..=u8::MAX {
                for c in 0..=u8::MAX {
                    for d in 0..=u8::MAX {
                        let ip = IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d));
                        assert_eq!(ip.is_global(), is_global_hardcoded(ip), "IP mismatch: {ip}");
                    }
                }
            }
        }
    }

    #[test]
    #[ignore = "random IPv6 check is too slow for the regular test suite"]
    fn test_ipv6_global() {
        use rand::RngExt;

        std::thread::scope(|s| {
            for t in 0..16 {
                let _handle = s.spawn(move || {
                    let mut v = [0u8; 16];
                    let mut rng = rand::rng();

                    for i in 0..20 {
                        println!("Thread {t} Iter: {i}/50");
                        for _ in 0..500_000_000 {
                            rng.fill(&mut v);
                            let ip = IpAddr::V6(std::net::Ipv6Addr::from(v));
                            assert_eq!(ip.is_global(), is_global_hardcoded(ip), "IP mismatch: {ip}");
                        }
                    }
                });
            }
        });
    }
}

#[cfg(test)]
mod query_log_tests {
    use super::{MAX_LOGGED_QUERY_BYTES, redact_query_values};

    #[test]
    fn test_redact_query_values() {
        assert_eq!(redact_query_values("code=SECRET"), "code=…");
        assert_eq!(redact_query_values("code=SECRET&other=SECRET"), "code=…&other=…");
        assert_eq!(redact_query_values("a=1&b=2&flag"), "a=…&b=…&flag");
        assert_eq!(redact_query_values("a=b=SECRET"), "a=…");
        assert_eq!(redact_query_values("a=1&&=SECRET"), "a=…&&=…");
        assert_eq!(redact_query_values("a=x%26b%3DSECRET"), "a=…");
        assert_eq!(redact_query_values("a=1;b=SECRET"), "a=…");
        assert_eq!(redact_query_values("a=1&a=SECRET"), "a=…&a=…");
        assert_eq!(redact_query_values(""), "");
    }

    #[test]
    fn test_redacted_query_truncates_on_a_char_boundary() {
        let name = "a".repeat(MAX_LOGGED_QUERY_BYTES - 1);
        let query = redact_query_values(&format!("{name}=SECRET"));
        assert_eq!(&query[..query.floor_char_boundary(MAX_LOGGED_QUERY_BYTES)], format!("{name}="));
    }
}

#[cfg(test)]
mod encrypted_string_tests {
    use super::is_valid_rsa_encrypted_string as valid;

    #[test]
    fn rsa_encrypted_strings_are_validated() {
        assert!(valid("3.YWJjZA=="));
        assert!(valid("4.YWJjZA=="));
        assert!(valid("6.YWJjZA==|YWJjZA=="));
        assert!(!valid("2.YWJjZA==|YWJjZA==|YWJjZA=="), "symmetric type");
        assert!(!valid("YWJjZA=="), "no type");
        assert!(!valid("4.not base64!"));
        assert!(!valid("4.YWJjZA==|YWJjZA=="), "one piece too many");
        assert!(!valid("5.YWJjZA=="), "one piece too few");
        assert!(!valid("4.YWJjZB=="), "padding bits set");
        assert!(!valid("4."), "empty piece");
        assert!(!valid(""));
    }
}

#[cfg(test)]
mod display_size_tests {
    use super::get_display_size;

    #[test]
    fn sizes_format_to_the_largest_unit_that_fits() {
        assert_eq!(get_display_size(0), "0.00 bytes");
        assert_eq!(get_display_size(512), "512.00 bytes");
        // Exactly at the KB boundary is not greater than 1024, so it stays in bytes
        assert_eq!(get_display_size(1024), "1024.00 bytes");
        assert_eq!(get_display_size(1536), "1.50 KB");
        assert_eq!(get_display_size(2 * 1024 * 1024), "2.00 MB");
        assert_eq!(get_display_size(2050 * 1024 * 1024 * 1024), "2.00 TB");
    }

    #[test]
    fn huge_sizes_stop_at_the_last_unit() {
        // i64::MAX is 8192 PB; dividing further would run off the units table
        assert_eq!(get_display_size(i64::MAX), "8192.00 PB");
    }
}

#[cfg(test)]
mod is_global_hardcoded_tests {
    use super::is_global_hardcoded as is_global;
    use core::net::IpAddr;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn publicly_routable_addresses_are_global() {
        assert!(is_global(ip("8.8.8.8")));
        assert!(is_global(ip("1.1.1.1")));
        assert!(is_global(ip("2606:4700::1111")));
        assert!(is_global(ip("2620:fe::fe")));
        // Just outside the special ranges on both sides
        assert!(is_global(ip("100.63.0.1")));
        assert!(is_global(ip("100.128.0.1")));
        assert!(is_global(ip("198.20.0.1")));
        // Anycast and special-use addresses inside 2001::/23 that are documented globally reachable
        assert!(is_global(ip("2001:1::1")));
        assert!(is_global(ip("2001:1::2")));
        assert!(is_global(ip("2001:1::3")));
        assert!(is_global(ip("2001:3::1")));
        assert!(is_global(ip("2001:4:112::1")));
        assert!(is_global(ip("2001:20::1")));
        assert!(is_global(ip("2001:30::1")));
    }

    #[test]
    fn special_purpose_ipv4_ranges_are_not_global() {
        for not_global in [
            "0.0.0.1",         // this network
            "10.0.0.1",        // private
            "172.16.0.1",      // private
            "192.168.1.1",     // private
            "100.64.0.1",      // shared (CGNAT)
            "127.0.0.1",       // loopback
            "169.254.1.1",     // link-local
            "192.0.0.1",       // reserved for future protocols
            "192.88.99.2",     // 6a44 relay anycast
            "203.0.113.1",     // documentation
            "198.18.0.1",      // benchmarking
            "240.0.0.1",       // reserved
            "255.255.255.255", // broadcast
        ] {
            assert!(!is_global(ip(not_global)), "{not_global} should not be global");
        }
        // The two globally reachable addresses inside 192.0.0.0/24 stay global
        assert!(is_global(ip("192.0.0.9")));
        assert!(is_global(ip("192.0.0.10")));
    }

    #[test]
    fn special_purpose_ipv6_ranges_are_not_global() {
        for not_global in [
            "::",                 // unspecified
            "::1",                // loopback
            "::ffff:192.168.1.1", // IPv4-mapped
            "::ffff:8.8.8.8",     // IPv4-mapped, even when embedded is global
            "64:ff9b:1::1",       // IPv4-IPv6 translation
            "100::1",             // discard-only prefix
            "100:0:0:1::1",       // dummy IPv6 prefix
            "2002::1",            // 6to4
            "2001:db8::1",        // documentation
            "2001:1::4",          // IETF protocol assignments, not one of the globally reachable anycast exceptions
            "3fff:1::1",          // documentation
            "5f00::1",            // SRv6 SIDs
            "fc00::1",            // unique-local
            "fd12::1",            // unique-local
            "fe80::1",            // link-local
        ] {
            assert!(!is_global(ip(not_global)), "{not_global} should not be global");
        }
    }
}

#[cfg(test)]
mod experimental_feature_flags_tests {
    use super::{FeatureFlagFilter, parse_experimental_client_feature_flags};

    fn flags(input: &str, filter: &FeatureFlagFilter) -> Vec<String> {
        let mut flags = parse_experimental_client_feature_flags(input, filter).into_keys().collect::<Vec<_>>();
        flags.sort();
        flags
    }

    #[test]
    fn parses_valid_flags_and_ignores_empty_entries() {
        assert_eq!(
            flags("ssh-agent-v2,, pm-32009-new-item-types ,,", &FeatureFlagFilter::ValidOnly),
            ["pm-32009-new-item-types", "ssh-agent-v2"]
        );
    }

    #[test]
    fn filters_to_whether_the_flag_is_supported() {
        assert_eq!(flags("ssh-agent-v2, made-up-flag", &FeatureFlagFilter::ValidOnly), ["ssh-agent-v2"]);
        assert_eq!(flags("ssh-agent-v2, made-up-flag", &FeatureFlagFilter::InvalidOnly), ["made-up-flag"]);
    }

    #[test]
    fn empty_input_yields_no_flags() {
        assert!(flags("", &FeatureFlagFilter::ValidOnly).is_empty());
        assert!(flags("", &FeatureFlagFilter::InvalidOnly).is_empty());
    }
}
