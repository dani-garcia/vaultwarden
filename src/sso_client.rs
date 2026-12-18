use std::{borrow::Cow, collections::HashSet, pin::Pin, sync::LazyLock, time::Duration};

use chrono::Utc;
use openidconnect::{
    AccessToken, AdditionalProviderMetadata, AsyncHttpClient, AuthDisplay, AuthPrompt, AuthType, AuthenticationFlow,
    AuthorizationCode, AuthorizationRequest, ClientId, ClientSecret, CsrfToken, EmptyAdditionalClaims,
    EmptyExtraTokenFields, EndpointNotSet, EndpointSet, HttpClientError, HttpRequest, HttpResponse, IdTokenClaims,
    IdTokenFields, IntrospectionUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, ProviderMetadata,
    RefreshToken, RequestTokenError, ResponseType, Scope, StandardErrorResponse, StandardTokenResponse,
    SubjectIdentifier, TokenIntrospectionResponse, UserInfoError,
    core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreClaimName, CoreClaimType, CoreClient, CoreClientAuthMethod,
        CoreErrorResponseType, CoreGenderClaim, CoreGrantType, CoreIdTokenVerifier, CoreJsonWebKey,
        CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreJwsSigningAlgorithm, CoreResponseMode,
        CoreResponseType, CoreRevocableToken, CoreRevocationErrorResponse, CoreSubjectIdentifierType,
        CoreTokenIntrospectionResponse, CoreTokenResponse, CoreTokenType, CoreUserInfoClaims,
    },
    http,
};
use regex::Regex;
use serde_with::{DefaultOnError, DeserializeAs, Same, serde_as};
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
/// OpenID Connect Core client.
pub type CustomClient = openidconnect::Client<
    EmptyAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    CoreTokenResponse,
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

#[serde_as]
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct IntrospectionMetadata {
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnError")]
    introspection_endpoint: Option<IntrospectionUrl>,
    #[serde(default, deserialize_with = "IntrospectionMetadata::deserialize_auth_methods")]
    introspection_endpoint_auth_methods_supported: Option<Vec<CoreClientAuthMethod>>,
}

impl AdditionalProviderMetadata for IntrospectionMetadata {}

impl IntrospectionMetadata {
    fn deserialize_auth_methods<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<CoreClientAuthMethod>>, D::Error> {
        // An invalid advertisement is an empty list. An omitted field inherits the token endpoint auth method.
        DefaultOnError::<Same>::deserialize_as(deserializer).map(Some)
    }

    fn introspection(&self) -> Option<Introspection> {
        let endpoint = self.introspection_endpoint.as_ref()?;
        if endpoint.url().scheme() != "https" {
            return None;
        }

        let auth_type = if let Some(methods) = &self.introspection_endpoint_auth_methods_supported {
            if methods.contains(&CoreClientAuthMethod::ClientSecretBasic) {
                Some(AuthType::BasicAuth)
            } else if methods.contains(&CoreClientAuthMethod::ClientSecretPost) {
                Some(AuthType::RequestBody)
            } else {
                return None;
            }
        } else {
            // Reuse the token endpoint authentication when discovery omits introspection methods.
            None
        };

        Some(Introspection {
            endpoint: endpoint.clone(),
            auth_type,
        })
    }
}

#[derive(Clone)]
struct Introspection {
    endpoint: IntrospectionUrl,
    auth_type: Option<AuthType>,
}

type SsoProviderMetadata = ProviderMetadata<
    IntrospectionMetadata,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

#[derive(Clone)]
pub struct Client {
    pub http_client: OidcHttpClient,
    pub core_client: CustomClient,
    introspection: Option<Introspection>,
}

#[derive(Clone)]
pub struct OidcHttpClient {
    client: reqwest::Client,
    #[cfg(test)]
    mock: Option<fn(HttpRequest) -> HttpResponse>,
}

impl OidcHttpClient {
    fn new() -> Result<Self, reqwest::Error> {
        get_reqwest_client_builder(false).redirect(reqwest::redirect::Policy::none()).build().map(|client| Self {
            client,
            #[cfg(test)]
            mock: None,
        })
    }
}

impl<'c> AsyncHttpClient<'c> for OidcHttpClient {
    type Error = HttpClientError<reqwest::Error>;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + Sync + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            #[cfg(test)]
            if let Some(mock) = self.mock {
                return Ok(mock(request));
            }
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

        let provider_metadata = match SsoProviderMetadata::discover_async(issuer_url, &http_client).await {
            Err(err) => err_code!(format!("Failed to discover OpenID provider: {err}"), 503),
            Ok(metadata) => metadata,
        };

        Self::from_metadata(provider_metadata, client_id, client_secret, http_client)
    }

    // Metadata Vaultwarden cannot use is a provider configuration problem, not a rejection of the
    // session: answer 503 like a failed discovery so sessions resume once the provider is fixed.
    fn from_metadata(
        provider_metadata: SsoProviderMetadata,
        client_id: ClientId,
        client_secret: ClientSecret,
        http_client: OidcHttpClient,
    ) -> ApiResult<Self> {
        let auth_methods: Option<HashSet<CoreClientAuthMethod>> = provider_metadata
            .token_endpoint_auth_methods_supported()
            .map(|v| v.iter().map(ToOwned::to_owned).collect());

        let introspection = provider_metadata.additional_metadata().introspection();

        let mut base_client = CoreClient::from_provider_metadata(provider_metadata, client_id, Some(client_secret));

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
            introspection,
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
                EmptyAdditionalClaims,
                EmptyExtraTokenFields,
                CoreGenderClaim,
                CoreJweContentEncryptionAlgorithm,
                CoreJwsSigningAlgorithm,
            >,
            CoreTokenType,
        >,
        IdTokenClaims<EmptyAdditionalClaims, CoreGenderClaim>,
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
    ) -> ApiResult<CoreUserInfoClaims> {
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
    ) -> ApiResult<CoreUserInfoClaims> {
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

    pub async fn introspect_refresh_token(&self, refresh_token: &str) -> Option<i64> {
        self.introspect_refresh_token_with_client(refresh_token, &self.http_client).await
    }

    async fn introspect_refresh_token_with_client<C>(&self, refresh_token: &str, http_client: &C) -> Option<i64>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let introspection = self.introspection.as_ref()?;

        let mut client = self.core_client.clone().set_introspection_url(introspection.endpoint.clone());
        if let Some(auth_type) = &introspection.auth_type {
            client = client.set_auth_type(auth_type.clone());
        }
        // The library uses AccessToken for the token parameter; RFC 7662 also supports refresh tokens.
        let token = AccessToken::new(refresh_token.to_owned());
        let Ok(response) =
            client.introspect(&token).set_token_type_hint("refresh_token").request_async(http_client).await
        else {
            // A failed optional lookup must not discard a successfully rotated refresh token.
            warn!("Could not introspect SSO refresh token; using the default refresh token lifetime");
            return None;
        };
        if !response.active() {
            // This can also mean the client is not allowed to introspect this token (RFC 7662, section 2.2).
            return None;
        }
        response.exp().map(|exp| exp.timestamp()).filter(|exp| *exp > Utc::now().timestamp())
    }

    pub async fn exchange_refresh_token(&self, refresh_token: &str) -> Result<CoreTokenResponse, (u16, String)> {
        let rt = RefreshToken::new(refresh_token.to_owned());

        match self.core_client.exchange_refresh_token(&rt).request_async(&self.http_client).await {
            Err(err) => {
                error!("Request to exchange_refresh_token endpoint failed: {err}");
                let code = refresh_error_status(&err);
                Err((code, format!("Request to exchange_refresh_token endpoint failed: {err}")))
            }
            Ok(token_response) => Ok(token_response),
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

#[cfg(test)]
mod introspection_tests {
    use super::*;
    use openidconnect::{AuthUrl, IssuerUrl, TokenUrl, UserInfoUrl, core::CoreJsonWebKeySet};
    use std::{collections::HashMap, future::ready, io};

    fn client() -> Client {
        rustls::crypto::ring::default_provider().install_default().ok();
        Client {
            http_client: OidcHttpClient {
                client: reqwest::Client::new(),
                mock: None,
            },
            core_client: CoreClient::new(
                ClientId::new("client".to_owned()),
                IssuerUrl::new("https://sso.example.com/".to_owned()).unwrap(),
                CoreJsonWebKeySet::new(Vec::new()),
            )
            .set_client_secret(ClientSecret::new("secret".to_owned()))
            .set_auth_uri(AuthUrl::new("https://sso.example.com/authorize".to_owned()).unwrap())
            .set_token_uri(TokenUrl::new("https://sso.example.com/token".to_owned()).unwrap())
            .set_user_info_url(UserInfoUrl::new("https://sso.example.com/userinfo".to_owned()).unwrap()),
            introspection: Some(Introspection {
                endpoint: IntrospectionUrl::new("https://sso.example.com/introspect".to_owned()).unwrap(),
                auth_type: None,
            }),
        }
    }

    fn response(status: u16, body: &str) -> Result<HttpResponse, io::Error> {
        Ok(http::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(body.as_bytes().to_vec())
            .unwrap())
    }

    #[test]
    fn discovery_ignores_invalid_or_insecure_introspection_metadata() {
        let discovery = json!({
            "issuer": "https://sso.example.com/",
            "authorization_endpoint": "https://sso.example.com/authorize",
            "token_endpoint": "https://sso.example.com/token",
            "jwks_uri": "https://sso.example.com/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        });
        let metadata: SsoProviderMetadata = serde_json::from_value(discovery.clone()).unwrap();
        assert!(metadata.additional_metadata().introspection().is_none());

        for endpoint in [json!(false), json!("relative/path"), json!("http://sso.example.com/introspect")] {
            let mut document = discovery.clone();
            document["introspection_endpoint"] = endpoint;
            let metadata: SsoProviderMetadata = serde_json::from_value(document).unwrap();
            assert_eq!(metadata.token_endpoint().unwrap().as_str(), "https://sso.example.com/token");
            assert!(metadata.additional_metadata().introspection().is_none());
        }

        let mut document = discovery;
        document["introspection_endpoint"] = json!("https://sso.example.com/introspect");
        let metadata: SsoProviderMetadata = serde_json::from_value(document.clone()).unwrap();
        let introspection = metadata.additional_metadata().introspection().unwrap();
        assert_eq!(introspection.endpoint.as_str(), "https://sso.example.com/introspect");
        assert!(introspection.auth_type.is_none());

        for methods in
            [json!(null), json!("client_secret_basic"), json!(["client_secret_basic", 42]), json!(["private_key_jwt"])]
        {
            document["introspection_endpoint_auth_methods_supported"] = methods;
            let metadata: SsoProviderMetadata = serde_json::from_value(document.clone()).unwrap();
            assert_eq!(metadata.token_endpoint().unwrap().as_str(), "https://sso.example.com/token");
            assert!(metadata.additional_metadata().introspection().is_none());
        }
        document["introspection_endpoint_auth_methods_supported"] = json!(["client_secret_post"]);
        let metadata: SsoProviderMetadata = serde_json::from_value(document).unwrap();
        assert!(matches!(
            metadata.additional_metadata().introspection().unwrap().auth_type,
            Some(AuthType::RequestBody)
        ));
    }

    #[tokio::test]
    async fn introspects_opaque_refresh_token() {
        let http_client = |request: HttpRequest| {
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri(), "https://sso.example.com/introspect");
            assert_eq!(request.headers()["authorization"], "Basic Y2xpZW50OnNlY3JldA==");
            let params: HashMap<_, _> = url::form_urlencoded::parse(request.body()).collect();
            assert_eq!(params.get("token").unwrap(), "opaque-refresh-token");
            assert_eq!(params.get("token_type_hint").unwrap(), "refresh_token");
            ready(response(200, r#"{"active":true,"exp":4000000000}"#))
        };
        let expires_at = client().introspect_refresh_token_with_client("opaque-refresh-token", &http_client).await;
        assert_eq!(expires_at, Some(4_000_000_000));
    }

    #[tokio::test]
    async fn introspection_without_usable_expiry_keeps_fallback() {
        for (status, body) in [
            (200, r#"{"active":true}"#),
            (200, r#"{"active":false,"exp":4000000000}"#),
            (200, r#"{"active":true,"exp":1}"#),
            (200, r#"{"active":true,"exp":"invalid"}"#),
            (200, "invalid json"),
            (401, r#"{"error":"invalid_client"}"#),
            (503, ""),
        ] {
            let http_client = |_: HttpRequest| ready(response(status, body));
            assert_eq!(
                client().introspect_refresh_token_with_client("opaque", &http_client).await,
                None,
                "status={status}, body={body}"
            );
        }
        let http_client = |_: HttpRequest| ready(Err::<HttpResponse, _>(io::Error::other("provider unavailable")));
        assert_eq!(client().introspect_refresh_token_with_client("opaque", &http_client).await, None);
    }

    #[tokio::test]
    async fn introspection_can_use_client_secret_post() {
        let mut client = client();
        client.introspection.as_mut().unwrap().auth_type = Some(AuthType::RequestBody);
        let http_client = |request: HttpRequest| {
            assert!(!request.headers().contains_key("authorization"));
            let params: HashMap<_, _> = url::form_urlencoded::parse(request.body()).collect();
            assert_eq!(params.get("client_id").unwrap(), "client");
            assert_eq!(params.get("client_secret").unwrap(), "secret");
            ready(response(200, r#"{"active":true,"exp":4000000000}"#))
        };
        assert_eq!(client.introspect_refresh_token_with_client("opaque", &http_client).await, Some(4_000_000_000));
    }

    #[tokio::test]
    async fn skips_introspection_without_endpoint() {
        let http_client = |_: HttpRequest| -> std::future::Ready<Result<HttpResponse, io::Error>> {
            panic!("Introspection should not be called");
        };
        let mut client = client();
        client.introspection = None;
        assert_eq!(client.introspect_refresh_token_with_client("opaque", &http_client).await, None);
    }

    #[tokio::test]
    async fn refresh_preserves_token_lifetime_and_provider_error_status() {
        use crate::{
            auth::{self, AuthMethod, AuthTokens, TokenWrapper},
            db::models::{Device, User},
            sso,
            util::get_uuid,
        };

        fn replacement_jwt() -> String {
            jsonwebtoken::encode(
                &jsonwebtoken::Header::default(),
                &json!({"exp": 4_100_000_000_i64, "nbf": 1_700_000_100, "iss": "https://sso.example.com/"}),
                &jsonwebtoken::EncodingKey::from_secret(&[0; 32]).unwrap(),
            )
            .unwrap()
        }

        // CONFIG and the JWT signing keys are process global.
        if std::env::var_os("VAULTWARDEN_SSO_REFRESH_TEST").is_none() {
            let data = std::env::temp_dir().join(format!("vaultwarden-sso-test-{}", get_uuid()));
            std::fs::create_dir(&data).unwrap();
            let env_file = data.join(".env");
            std::fs::write(&env_file, "").unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap(), "--nocapture"])
                .env("VAULTWARDEN_SSO_REFRESH_TEST", "1")
                .env("ENV_FILE", env_file)
                .env("DATA_FOLDER", &data)
                .env("CONFIG_FILE", data.join("config.json"))
                .env("RSA_KEY_FILENAME", data.join("rsa_key"))
                .env("DATABASE_URL", "sqlite://:memory:")
                .env("SSO_ENABLED", "true")
                .env("SSO_AUTHORITY", "https://sso.example.com/")
                .env("SSO_CLIENT_ID", "client")
                .env("SSO_CLIENT_SECRET", "secret")
                .env("SSO_AUTH_ONLY_NOT_SESSION", "false")
                .env("SSO_CLIENT_CACHE_EXPIRATION", "60")
                .output();
            std::fs::remove_dir_all(&data).unwrap();
            let output = output.unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        auth::initialize_keys().await.unwrap();
        let mut client = client();
        client.http_client.mock = Some(|request| {
            let params: HashMap<_, _> = url::form_urlencoded::parse(request.body()).collect();
            let body = match request.uri().path() {
                "/token" => match params["refresh_token"].as_ref() {
                    "old-token" => {
                        r#"{"access_token":"access","token_type":"Bearer","expires_in":3600,"refresh_token":"new-token"}"#
                    }
                    "retained-token" => r#"{"access_token":"access","token_type":"Bearer","expires_in":3600}"#,
                    "same-token" => {
                        r#"{"access_token":"access","token_type":"Bearer","expires_in":3600,"refresh_token":"same-token"}"#
                    }
                    "rejected-token" => return response(400, r#"{"error":"invalid_grant"}"#).unwrap(),
                    "provider-unavailable" => {
                        return response(400, r#"{"error":"temporarily_unavailable"}"#).unwrap();
                    }
                    "before-jwt" => {
                        return response(
                            200,
                            &json!({
                                "access_token": "access",
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "refresh_token": replacement_jwt(),
                            })
                            .to_string(),
                        )
                        .unwrap();
                    }
                    token => panic!("Unexpected token in refresh exchange: {token}"),
                },
                "/introspect" => match params["token"].as_ref() {
                    "new-token" => r#"{"active":true,"exp":4000000000}"#,
                    token => panic!("Unexpected token in introspection: {token}"),
                },
                path => panic!("Unexpected request: {path}"),
            };
            response(200, body).unwrap()
        });
        CLIENT_CACHE.insert(CLIENT_CACHE_KEY, client);

        let user = User::new("user@example.com", None);
        let device = Device::new(get_uuid().into(), user.uuid.clone(), "Test device".to_owned(), 0);
        let provider_jwt = replacement_jwt();
        let existing_nbf = 1_700_000_000;
        let existing_exp = 3_900_000_000;
        for (incoming, expected, nbf, exp) in [
            ("old-token", "new-token", None, 4_000_000_000),
            ("retained-token", "retained-token", Some(existing_nbf), existing_exp),
            ("same-token", "same-token", Some(existing_nbf), existing_exp),
            ("before-jwt", provider_jwt.as_str(), Some(1_700_000_100), 4_100_000_000),
        ] {
            let mut claims = AuthTokens::new(&device, &user, AuthMethod::Sso, None).refresh_claims;
            claims.token = Some(TokenWrapper::Refresh(incoming.to_owned()));
            claims.nbf = existing_nbf;
            claims.exp = existing_exp;
            let tokens = sso::exchange_refresh_token(&device, &user, None, claims).await.unwrap();
            let claims = auth::decode_refresh(&tokens.refresh_token()).unwrap();
            assert_eq!(claims.exp, exp);
            if let Some(nbf) = nbf {
                assert_eq!(claims.nbf, nbf);
            }
            assert!(matches!(claims.token, Some(TokenWrapper::Refresh(token)) if token == expected));
        }

        for (incoming, expected_status) in [("rejected-token", 400), ("provider-unavailable", 503)] {
            let mut claims = AuthTokens::new(&device, &user, AuthMethod::Sso, None).refresh_claims;
            claims.token = Some(TokenWrapper::Refresh(incoming.to_owned()));
            let err = sso::exchange_refresh_token(&device, &user, None, claims).await.unwrap_err();
            assert_eq!(err.get_code(), expected_status);
        }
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
        let core_client = CoreClient::new(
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
                mock: None,
            },
            core_client,
            introspection: None,
        }
    }

    async fn refresh_status(base: &str) -> u16 {
        let result = test_client(base).exchange_refresh_token("refresh").await;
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
        use openidconnect::{JsonWebKeySetUrl, ResponseTypes};

        let base = "https://idp.example.com";
        let metadata = SsoProviderMetadata::new(
            IssuerUrl::new(base.to_owned()).unwrap(),
            AuthUrl::new(format!("{base}/auth")).unwrap(),
            JsonWebKeySetUrl::new(format!("{base}/jwks")).unwrap(),
            vec![ResponseTypes::new(vec![CoreResponseType::Code])],
            vec![CoreSubjectIdentifierType::Public],
            vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
            IntrospectionMetadata::default(),
        )
        .set_token_endpoint(Some(TokenUrl::new(format!("{base}/token")).unwrap()))
        .set_userinfo_endpoint(Some(UserInfoUrl::new(format!("{base}/userinfo")).unwrap()));
        let status = |metadata: SsoProviderMetadata| {
            rustls::crypto::ring::default_provider().install_default().ok();
            let http_client = OidcHttpClient {
                client: reqwest::Client::new(),
                mock: None,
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
