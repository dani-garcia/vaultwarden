use std::{borrow::Cow, collections::HashSet, pin::Pin, sync::LazyLock, time::Duration};

use openidconnect::{
    AccessToken, AdditionalClaims, AsyncHttpClient, AuthDisplay, AuthPrompt, AuthType, AuthenticationFlow,
    AuthorizationCode, AuthorizationRequest, ClientId, ClientSecret, CsrfToken, EmptyExtraTokenFields,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpClientError, HttpRequest, HttpResponse, IdTokenClaims,
    IdTokenFields, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RefreshToken, RequestTokenError,
    ResponseType, Scope, StandardErrorResponse, StandardTokenResponse, SubjectIdentifier, UserInfoClaims,
    UserInfoError,
    core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreClientAuthMethod, CoreErrorResponseType, CoreGenderClaim,
        CoreIdTokenVerifier, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
        CoreProviderMetadata, CoreResponseType, CoreRevocableToken, CoreRevocationErrorResponse,
        CoreTokenIntrospectionResponse, CoreTokenType,
    },
    http,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    db::models::SsoAuth,
    error::Error,
    http_client::get_reqwest_client_builder,
    sso::{OIDCCode, OIDCCodeChallenge, OIDCCodeVerifier, OIDCState},
};

const CLIENT_CACHE_KEY: &str = "sso-client";
static CLIENT_CACHE: LazyLock<moka::sync::Cache<&'static str, Client>> = LazyLock::new(|| {
    moka::sync::Cache::builder()
        .max_capacity(1)
        .time_to_live(Duration::from_secs(u64::from(CONFIG.sso_client_cache_expiration())))
        .build()
});
static REFRESH_CACHE: LazyLock<moka::future::Cache<String, RefreshResult>> =
    LazyLock::new(|| moka::future::Cache::builder().max_capacity(1000).time_to_live(Duration::from_secs(30)).build());

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct AllAdditionalClaims {
    #[serde(flatten)]
    pub claims: Value,
}

impl AdditionalClaims for AllAdditionalClaims {}

pub type MetadataClient = openidconnect::Client<
    AllAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    StandardTokenResponse<
        IdTokenFields<
            AllAdditionalClaims,
            EmptyExtraTokenFields,
            CoreGenderClaim,
            CoreJweContentEncryptionAlgorithm,
            CoreJwsSigningAlgorithm,
        >,
        CoreTokenType,
    >,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

pub type CustomClient = openidconnect::Client<
    AllAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    StandardTokenResponse<
        IdTokenFields<
            AllAdditionalClaims,
            EmptyExtraTokenFields,
            CoreGenderClaim,
            CoreJweContentEncryptionAlgorithm,
            CoreJwsSigningAlgorithm,
        >,
        CoreTokenType,
    >,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointSet,
>;

pub type RefreshTokenResponse = (Option<String>, AccessToken, Option<Duration>);
// The error carries the HTTP status to answer with, see `refresh_error_status`.
type RefreshResult = Result<RefreshTokenResponse, (u16, String)>;

#[derive(Clone)]
pub struct Client {
    pub http_client: OidcHttpClient,
    pub core_client: CustomClient,
}

#[derive(Clone)]
pub struct OidcHttpClient {
    client: reqwest::Client,
}

impl OidcHttpClient {
    fn new() -> Result<Self, reqwest::Error> {
        get_reqwest_client_builder(false).redirect(reqwest::redirect::Policy::none()).build().map(|client| Self {
            client,
        })
    }
}

impl<'c> AsyncHttpClient<'c> for OidcHttpClient {
    type Error = HttpClientError<reqwest::Error>;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + Sync + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let response = self
                .client
                .execute(request.try_into().map_err(Box::new)?)
                .await
                .inspect_err(|e| debug!("Request failed {e:?}"))
                .map_err(Box::new)?;

            // A provider answering with a 5xx, 408 or 429 did not handle the request, whatever its body says.
            // Failing here keeps oauth2 from reading an OAuth error body and dropping the status.
            let status = response.status();
            if status.is_server_error()
                || status == http::StatusCode::REQUEST_TIMEOUT
                || status == http::StatusCode::TOO_MANY_REQUESTS
            {
                return Err(HttpClientError::Other(format!("Provider returned {status}")));
            }

            let mut builder = http::Response::builder().status(response.status()).version(response.version());

            for (name, value) in response.headers() {
                builder = builder.header(name, value);
            }

            let body = response.bytes().await.map_err(Box::new)?;
            if CONFIG.sso_debug_tokens() {
                debug!("Response body {}", String::from_utf8_lossy(&body));
            }
            builder.body(body.to_vec()).map_err(HttpClientError::Http)
        })
    }
}

impl Client {
    // Call the OpenId discovery endpoint to retrieve configuration
    async fn get_client() -> ApiResult<Self> {
        let client_id = ClientId::new(CONFIG.sso_client_id());
        let client_secret = ClientSecret::new(CONFIG.sso_client_secret());

        let issuer_url = CONFIG.sso_issuer_url()?;

        let http_client = match OidcHttpClient::new() {
            Err(err) => err!(format!("Failed to build http client: {err}")),
            Ok(client) => client,
        };

        let provider_metadata = match CoreProviderMetadata::discover_async(issuer_url, &http_client).await {
            Err(err) => err_code!(format!("Failed to discover OpenID provider: {err}"), 503),
            Ok(metadata) => metadata,
        };

        Self::from_metadata(provider_metadata, client_id, client_secret, http_client)
    }

    // Metadata Vaultwarden cannot use is a provider configuration problem, not a rejection of the
    // session: answer 503 like a failed discovery so sessions resume once the provider is fixed.
    fn from_metadata(
        provider_metadata: CoreProviderMetadata,
        client_id: ClientId,
        client_secret: ClientSecret,
        http_client: OidcHttpClient,
    ) -> ApiResult<Self> {
        let auth_methods: Option<HashSet<CoreClientAuthMethod>> = provider_metadata
            .token_endpoint_auth_methods_supported()
            .map(|v| v.iter().map(ToOwned::to_owned).collect());

        let mut base_client = MetadataClient::from_provider_metadata(provider_metadata, client_id, Some(client_secret));

        if let Some(am) = auth_methods {
            if am.contains(&CoreClientAuthMethod::ClientSecretBasic) {
                base_client = base_client.set_auth_type(AuthType::BasicAuth); // Default
            } else if am.contains(&CoreClientAuthMethod::ClientSecretPost) {
                base_client = base_client.set_auth_type(AuthType::RequestBody);
            } else {
                err_code!(format!("No supported auth_methods (only basic or request body), advertised: {am:?}"), 503);
            }
        }

        let token_uri = if let Some(uri) = base_client.token_uri() {
            uri.clone()
        } else {
            err_code!("Failed to discover token_url, cannot proceed", 503)
        };

        let user_info_url = if let Some(url) = base_client.user_info_url() {
            url.clone()
        } else {
            err_code!("Failed to discover user_info url, cannot proceed", 503)
        };

        let core_client = base_client
            .set_redirect_uri(CONFIG.sso_redirect_url()?)
            .set_token_uri(token_uri)
            .set_user_info_url(user_info_url);

        Ok(Self {
            http_client,
            core_client,
        })
    }

    // Simple cache to prevent recalling the discovery endpoint each time
    pub async fn cached() -> ApiResult<Self> {
        if CONFIG.sso_client_cache_expiration() > 0 {
            match CLIENT_CACHE.get(CLIENT_CACHE_KEY) {
                Some(client) => Ok(client),
                None => Self::get_client().await.inspect(|client| {
                    debug!("Inserting new client in cache");
                    CLIENT_CACHE.insert(CLIENT_CACHE_KEY, client.clone());
                }),
            }
        } else {
            Self::get_client().await
        }
    }

    pub fn invalidate() {
        if CONFIG.sso_client_cache_expiration() > 0 {
            CLIENT_CACHE.invalidate(CLIENT_CACHE_KEY);
        }
    }

    // The `state` is encoded using base64 to ensure no issue with providers (It contains the Organization identifier).
    pub async fn authorize_url(
        state: OIDCState,
        client_challenge: OIDCCodeChallenge,
        redirect_uri: String,
        binding_hash: Option<String>,
    ) -> ApiResult<(Url, SsoAuth)> {
        let scopes = CONFIG.sso_scopes_vec().into_iter().map(Scope::new);
        let base64_state = data_encoding::BASE64.encode(state.as_bytes());

        let client = Self::cached().await?;
        let mut auth_req = client
            .core_client
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                || CsrfToken::new(base64_state),
                Nonce::new_random,
            )
            .add_scopes(scopes)
            .add_extra_params(CONFIG.sso_authorize_extra_params_vec());

        if CONFIG.sso_pkce() {
            auth_req = auth_req
                .add_extra_param::<&str, String>("code_challenge", client_challenge.clone().into())
                .add_extra_param("code_challenge_method", "S256");
        }

        let (auth_url, _, nonce) = auth_req.url();
        Ok((auth_url, SsoAuth::new(state, client_challenge, nonce.secret().clone(), redirect_uri, binding_hash)))
    }

    // Check the client's PKCE verifier against the challenge it sent when starting the flow
    pub fn check_client_verifier(client_verifier: &OIDCCodeVerifier, sso_auth: &SsoAuth) -> EmptyResult {
        let verifier = PkceCodeVerifier::new(client_verifier.to_string());
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        if challenge.as_str() != &*sso_auth.client_challenge {
            err!("PKCE client challenge failed")
        }
        Ok(())
    }

    pub async fn exchange_code(
        &self,
        code: OIDCCode,
        client_verifier: OIDCCodeVerifier,
        sso_auth: &SsoAuth,
    ) -> ApiResult<(
        StandardTokenResponse<
            IdTokenFields<
                AllAdditionalClaims,
                EmptyExtraTokenFields,
                CoreGenderClaim,
                CoreJweContentEncryptionAlgorithm,
                CoreJwsSigningAlgorithm,
            >,
            CoreTokenType,
        >,
        IdTokenClaims<AllAdditionalClaims, CoreGenderClaim>,
    )> {
        let oidc_code = AuthorizationCode::new(code.to_string());

        let mut exchange = self.core_client.exchange_code(oidc_code);

        Self::check_client_verifier(&client_verifier, sso_auth)?;
        if CONFIG.sso_pkce() {
            exchange = exchange.set_pkce_verifier(PkceCodeVerifier::new(client_verifier.into()));
        }

        match exchange.request_async(&self.http_client).await {
            Err(err) => err!(format!("Failed to contact token endpoint: {err}")),
            Ok(token_response) => {
                let oidc_nonce = Nonce::new(sso_auth.nonce.clone());

                let Some(id_token) = token_response.extra_fields().id_token() else {
                    err!("Token response did not contain an id_token")
                };

                if CONFIG.sso_debug_tokens() {
                    debug!("Id token: {id_token}");
                    debug!("Access token: {}", token_response.access_token().secret());
                    debug!("Refresh token: {:?}", token_response.refresh_token().map(RefreshToken::secret));
                    debug!("Expiration time: {:?}", token_response.expires_in());
                }

                let id_claims = match id_token.claims(&self.vw_id_token_verifier(), &oidc_nonce) {
                    Ok(claims) => claims.clone(),
                    Err(err) => {
                        Self::invalidate();
                        err!(format!("Could not read id_token claims, {err}"));
                    }
                };

                Ok((token_response, id_claims))
            }
        }
    }

    pub async fn user_info(
        &self,
        access_token: AccessToken,
        expected_subject: Option<SubjectIdentifier>,
    ) -> ApiResult<UserInfoClaims<AllAdditionalClaims, CoreGenderClaim>> {
        match self.core_client.user_info(access_token, expected_subject).request_async(&self.http_client).await {
            Err(err) => {
                let code = user_info_error_status(&err);
                err_code!(format!("Request to user_info endpoint failed: {err}"), code)
            }
            Ok(user_info) => Ok(user_info),
        }
    }

    // At login the single-use authorization code is already redeemed when userinfo is asked and
    // `auth_response` is only saved after userinfo succeeds, so retrying the same request sends the
    // spent code again and fails: keep the plain 400 like the token endpoint does.
    pub async fn login_user_info(
        &self,
        access_token: AccessToken,
        expected_subject: SubjectIdentifier,
    ) -> ApiResult<UserInfoClaims<AllAdditionalClaims, CoreGenderClaim>> {
        self.user_info(access_token, Some(expected_subject)).await.map_err(|err| err.with_code(400))
    }

    pub async fn check_validity(access_token: String) -> EmptyResult {
        let client = Self::cached().await?;
        // No expected subject to verify against since only the access_token is kept after login
        match client.user_info(AccessToken::new(access_token), None).await {
            // The provider is down or misbehaving, the session is kept.
            Err(err) if err.is_server_error() => Err(err),
            Err(err) => {
                Err(Error::new_msg(format!("Failed to retrieve user info, token has probably been invalidated: {err}"))
                    .with_code(err.get_code()))
            }
            Ok(_) => Ok(()),
        }
    }

    pub fn vw_id_token_verifier(&self) -> CoreIdTokenVerifier<'_> {
        let mut verifier = self.core_client.id_token_verifier();
        if let Some(regex_str) = CONFIG.sso_audience_trusted() {
            match Regex::new(&regex_str) {
                Ok(regex) => {
                    verifier = verifier.set_other_audience_verifier_fn(move |aud| regex.is_match(aud));
                }
                Err(err) => {
                    error!("Failed to parse SSO_AUDIENCE_TRUSTED={regex_str} regex: {err}");
                }
            }
        }
        verifier
    }

    pub async fn exchange_refresh_token(&self, refresh_token: String) -> ApiResult<RefreshTokenResponse> {
        REFRESH_CACHE
            .get_with(refresh_token.clone(), async move { self.exchange_refresh_token_impl(refresh_token).await })
            .await
            .map_err(|(code, msg)| Error::new_msg(msg).with_code(code))
    }

    async fn exchange_refresh_token_impl(&self, refresh_token: String) -> RefreshResult {
        let rt = RefreshToken::new(refresh_token);

        match self.core_client.exchange_refresh_token(&rt).request_async(&self.http_client).await {
            Err(err) => {
                error!("Request to exchange_refresh_token endpoint failed: {err}");
                let code = refresh_error_status(&err);
                Err((code, format!("Request to exchange_refresh_token endpoint failed: {err}")))
            }
            Ok(token_response) => Ok((
                token_response.refresh_token().map(|token| token.secret().clone()),
                token_response.access_token().clone(),
                token_response.expires_in(),
            )),
        }
    }
}

trait AuthorizationRequestExt<'a> {
    fn add_extra_params<N: Into<Cow<'a, str>>, V: Into<Cow<'a, str>>>(self, params: Vec<(N, V)>) -> Self;
}

impl<'a, AD: AuthDisplay, P: AuthPrompt, RT: ResponseType> AuthorizationRequestExt<'a>
    for AuthorizationRequest<'a, AD, P, RT>
{
    fn add_extra_params<N: Into<Cow<'a, str>>, V: Into<Cow<'a, str>>>(mut self, params: Vec<(N, V)>) -> Self {
        for (key, value) in params {
            self = self.add_extra_param(key, value);
        }
        self
    }
}

fn refresh_error_status<RE>(err: &RequestTokenError<RE, StandardErrorResponse<CoreErrorResponseType>>) -> u16
where
    RE: std::error::Error + 'static,
{
    match err {
        // `invalid_client` is about Vaultwarden's registration, not the user's session.
        RequestTokenError::ServerResponse(resp) => match resp.error().as_ref() {
            "invalid_client" | "server_error" | "temporarily_unavailable" => 503,
            _ => 400,
        },
        RequestTokenError::Request(_) | RequestTokenError::Parse(..) | RequestTokenError::Other(_) => 503,
    }
}

fn user_info_error_status<RE>(err: &UserInfoError<RE>) -> u16
where
    RE: std::error::Error + 'static,
{
    // An expired, revoked or invalid access token is answered with a 401 (RFC 6750 section 3.1).
    // Anything else (rate limiting, a misconfigured scope, a body that does not parse) is not a rejection of the session.
    match err {
        UserInfoError::Response(status, ..) if *status == http::StatusCode::UNAUTHORIZED => 400,
        UserInfoError::ClaimsVerification(_) => 400,
        _ => 503,
    }
}

// The client reads CONFIG, so each test runs in a child process through test_db::run.
#[cfg(all(test, sqlite))]
mod tests {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };

    use openidconnect::{AuthUrl, IssuerUrl, JsonWebKeySet, TokenUrl, UserInfoUrl};

    use super::*;
    use crate::db::test_db;

    pub type TestClient = openidconnect::Client<
        AllAdditionalClaims,
        CoreAuthDisplay,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJsonWebKey,
        CoreAuthPrompt,
        StandardErrorResponse<CoreErrorResponseType>,
        StandardTokenResponse<
            IdTokenFields<
                AllAdditionalClaims,
                EmptyExtraTokenFields,
                CoreGenderClaim,
                CoreJweContentEncryptionAlgorithm,
                CoreJwsSigningAlgorithm,
            >,
            CoreTokenType,
        >,
        CoreTokenIntrospectionResponse,
        CoreRevocableToken,
        CoreRevocationErrorResponse,
        EndpointNotSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointNotSet,
    >;

    // Answers every request with `response`, after reading the whole request.
    fn mock_provider(response: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                read_request(&mut stream);
                stream.write_all(response.as_bytes()).ok();
            }
        });
        base
    }

    fn read_request(stream: &mut TcpStream) {
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut data = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                return;
            }
            data.extend_from_slice(&buf[..n]);
            if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
                let length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse().ok())
                    .unwrap_or(0);
                if data.len() >= end + 4 + length {
                    return;
                }
            }
        }
    }

    fn unreachable_provider() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    }

    fn test_client(base: &str) -> Client {
        // main() installs this at startup. Err means another test already installed it.
        rustls::crypto::ring::default_provider().install_default().ok();
        let core_client = TestClient::new(
            ClientId::new("vaultwarden".to_owned()),
            IssuerUrl::new(base.to_owned()).unwrap(),
            JsonWebKeySet::new(Vec::new()),
        )
        .set_client_secret(ClientSecret::new("secret".to_owned()))
        .set_auth_uri(AuthUrl::new(format!("{base}/auth")).unwrap())
        .set_token_uri(TokenUrl::new(format!("{base}/token")).unwrap())
        .set_user_info_url(UserInfoUrl::new(format!("{base}/userinfo")).unwrap());

        Client {
            http_client: OidcHttpClient {
                client: reqwest::Client::new(),
            },
            core_client,
        }
    }

    async fn refresh_status(base: &str) -> u16 {
        let result = test_client(base).exchange_refresh_token_impl("refresh".to_owned()).await;
        result.map_or_else(|(code, _)| code, |_| 200)
    }

    async fn user_info_status(base: &str) -> u16 {
        let result = test_client(base).user_info(AccessToken::new("access".to_owned()), None).await;
        result.map_or_else(|err| err.get_code(), |_| 200)
    }

    fn response(status: &str, content_type: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    async fn refresh_status_for(status: &str, content_type: &str, body: &str) -> u16 {
        refresh_status(&mock_provider(response(status, content_type, body))).await
    }

    async fn user_info_status_for(status: &str, content_type: &str, body: &str) -> u16 {
        user_info_status(&mock_provider(response(status, content_type, body))).await
    }

    #[test]
    fn test_refresh_rejected() {
        test_db::run(async |_| {
            let json = "application/json";
            assert_eq!(refresh_status_for("400 Bad Request", json, r#"{"error":"invalid_grant"}"#).await, 400);
            assert_eq!(refresh_status_for("400 Bad Request", json, r#"{"error":"invalid_request"}"#).await, 400);
            assert_eq!(refresh_status_for("400 Bad Request", json, r#"{"error":"unauthorized_client"}"#).await, 400);
            assert_eq!(refresh_status_for("403 Forbidden", json, r#"{"error":"access_denied"}"#).await, 400);
        });
    }

    #[test]
    fn test_refresh_provider_unavailable() {
        test_db::run(async |_| {
            let json = "application/json";
            assert_eq!(
                refresh_status_for("400 Bad Request", json, r#"{"error":"temporarily_unavailable"}"#).await,
                503
            );
            assert_eq!(refresh_status_for("400 Bad Request", json, r#"{"error":"server_error"}"#).await, 503);
            assert_eq!(refresh_status_for("401 Unauthorized", json, r#"{"error":"invalid_client"}"#).await, 503);
            assert_eq!(
                refresh_status_for("500 Internal Server Error", json, r#"{"error":"unknown_error"}"#).await,
                503
            );
            assert_eq!(
                refresh_status_for("429 Too Many Requests", json, r#"{"error":"Too many requests"}"#).await,
                503
            );
            assert_eq!(refresh_status_for("408 Request Timeout", json, r#"{"error":"invalid_request"}"#).await, 503);
            assert_eq!(refresh_status_for("502 Bad Gateway", "text/html", "Bad Gateway").await, 503);
        });
    }

    #[test]
    fn test_refresh_provider_unreachable() {
        test_db::run(async |_| {
            assert_eq!(refresh_status(&unreachable_provider()).await, 503);
        });
    }

    #[test]
    fn test_user_info_invalid_token() {
        test_db::run(async |_| {
            assert_eq!(
                user_info_status_for("401 Unauthorized", "application/json", r#"{"error":"invalid_token"}"#).await,
                400
            );
        });
    }

    #[test]
    fn test_user_info_provider_unavailable() {
        test_db::run(async |_| {
            assert_eq!(
                user_info_status_for("403 Forbidden", "application/json", r#"{"error":"insufficient_scope"}"#).await,
                503
            );
            assert_eq!(user_info_status_for("429 Too Many Requests", "text/plain", "Too many requests").await, 503);
            assert_eq!(user_info_status_for("502 Bad Gateway", "text/plain", "").await, 503);
            assert_eq!(user_info_status_for("200 OK", "text/html", "<html>Sign in</html>").await, 503);
        });
    }

    #[test]
    fn test_login_user_info_stays_400() {
        test_db::run(async |_| {
            let subject = SubjectIdentifier::new("subject".to_owned());
            let status = |base: String| {
                let subject = subject.clone();
                async move {
                    let result =
                        test_client(&base).login_user_info(AccessToken::new("access".to_owned()), subject).await;
                    result.map_or_else(|err| err.get_code(), |_| 200)
                }
            };
            assert_eq!(status(mock_provider(response("502 Bad Gateway", "text/plain", ""))).await, 400);
            assert_eq!(status(unreachable_provider()).await, 400);
        });
    }

    #[test]
    fn test_user_info_provider_unreachable() {
        test_db::run(async |_| {
            assert_eq!(user_info_status(&unreachable_provider()).await, 503);
        });
    }

    // These fail before from_metadata reads CONFIG, so no child process is needed.
    #[test]
    fn test_unusable_provider_metadata() {
        use openidconnect::{
            EmptyAdditionalProviderMetadata, JsonWebKeySetUrl, ResponseTypes,
            core::{CoreJwsSigningAlgorithm, CoreResponseType, CoreSubjectIdentifierType},
        };

        let base = "https://idp.example.com";
        let metadata = CoreProviderMetadata::new(
            IssuerUrl::new(base.to_owned()).unwrap(),
            AuthUrl::new(format!("{base}/auth")).unwrap(),
            JsonWebKeySetUrl::new(format!("{base}/jwks")).unwrap(),
            vec![ResponseTypes::new(vec![CoreResponseType::Code])],
            vec![CoreSubjectIdentifierType::Public],
            vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
            EmptyAdditionalProviderMetadata::default(),
        )
        .set_token_endpoint(Some(TokenUrl::new(format!("{base}/token")).unwrap()))
        .set_userinfo_endpoint(Some(UserInfoUrl::new(format!("{base}/userinfo")).unwrap()));
        let status = |metadata: CoreProviderMetadata| {
            rustls::crypto::ring::default_provider().install_default().ok();
            let http_client = OidcHttpClient {
                client: reqwest::Client::new(),
            };
            let result = Client::from_metadata(
                metadata,
                ClientId::new("vaultwarden".to_owned()),
                ClientSecret::new("secret".to_owned()),
                http_client,
            );
            result.map_or_else(|err| err.get_code(), |_| 200)
        };

        let private_key_jwt_only =
            metadata.clone().set_token_endpoint_auth_methods_supported(Some(vec![CoreClientAuthMethod::PrivateKeyJwt]));
        assert_eq!(status(private_key_jwt_only), 503);
        assert_eq!(status(metadata.clone().set_token_endpoint(None)), 503);
        assert_eq!(status(metadata.set_userinfo_endpoint(None)), 503);
    }
}
