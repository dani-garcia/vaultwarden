use std::{borrow::Cow, collections::HashSet, pin::Pin, sync::LazyLock, time::Duration};

use chrono::Utc;
use openidconnect::{
    AccessToken, AdditionalProviderMetadata, AsyncHttpClient, AuthDisplay, AuthPrompt, AuthType, AuthenticationFlow,
    AuthorizationCode, AuthorizationRequest, ClientId, ClientSecret, CsrfToken, EmptyAdditionalClaims,
    EmptyExtraTokenFields, EndpointNotSet, EndpointSet, HttpClientError, HttpRequest, HttpResponse, IdTokenClaims,
    IdTokenFields, IntrospectionUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, ProviderMetadata,
    RefreshToken, ResponseType, Scope, StandardErrorResponse, StandardTokenResponse, SubjectIdentifier,
    TokenIntrospectionResponse,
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
use url::Url;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    db::models::SsoAuth,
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
static REFRESH_CACHE: LazyLock<moka::future::Cache<String, Result<RefreshTokenResponse, String>>> =
    LazyLock::new(|| moka::future::Cache::builder().max_capacity(1000).time_to_live(Duration::from_secs(30)).build());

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

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct IntrospectionMetadata {
    // Keep extension fields untyped so invalid introspection metadata cannot break OIDC discovery.
    #[serde(flatten)]
    fields: serde_json::Map<String, serde_json::Value>,
}

impl AdditionalProviderMetadata for IntrospectionMetadata {}

impl IntrospectionMetadata {
    fn introspection(&self) -> Option<Introspection> {
        let endpoint = IntrospectionUrl::new(self.fields.get("introspection_endpoint")?.as_str()?.to_owned()).ok()?;
        if endpoint.url().scheme() != "https" {
            return None;
        }

        let auth_type = if let Some(methods) = self.fields.get("introspection_endpoint_auth_methods_supported") {
            let methods: Vec<CoreClientAuthMethod> = serde_json::from_value(methods.clone()).ok()?;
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
            endpoint,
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
pub struct RefreshTokenResponse {
    pub refresh_token: String,
    pub access_token: String,
    pub expires_in: Option<Duration>,
    pub refresh_token_expires_at: Option<i64>,
}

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
            Err(err) => err!(format!("Failed to discover OpenID provider: {err}")),
            Ok(metadata) => metadata,
        };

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
                err!(format!("No supported auth_methods (only basic or request body), advertised: {am:?}"));
            }
        }

        let token_uri = if let Some(uri) = base_client.token_uri() {
            uri.clone()
        } else {
            err!("Failed to discover token_url, cannot proceed")
        };

        let user_info_url = if let Some(url) = base_client.user_info_url() {
            url.clone()
        } else {
            err!("Failed to discover user_info url, cannot proceed")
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
            Err(err) => err!(format!("Request to user_info endpoint failed: {err}")),
            Ok(user_info) => Ok(user_info),
        }
    }

    pub async fn check_validity(access_token: String) -> EmptyResult {
        let client = Self::cached().await?;
        // No expected subject to verify against since only the access_token is kept after login
        match client.user_info(AccessToken::new(access_token), None).await {
            Err(err) => {
                err_silent!(format!("Failed to retrieve user info, token has probably been invalidated: {err}"))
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

    pub async fn refresh_token_expiry(&self, refresh_token: Option<&str>) -> Option<i64> {
        if CONFIG.sso_auth_only_not_session() {
            return None;
        }
        self.refresh_token_expiry_with_client(refresh_token, &self.http_client).await
    }

    async fn refresh_token_expiry_with_client<C>(&self, refresh_token: Option<&str>, http_client: &C) -> Option<i64>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let (Some(introspection), Some(token)) = (&self.introspection, refresh_token) else {
            return None;
        };
        if jsonwebtoken::dangerous::insecure_decode::<serde_json::Value>(token).is_ok() {
            return None;
        }

        let mut client = self.core_client.clone().set_introspection_url(introspection.endpoint.clone());
        if let Some(auth_type) = &introspection.auth_type {
            client = client.set_auth_type(auth_type.clone());
        }
        // The library uses AccessToken for the token parameter; RFC 7662 also supports refresh tokens.
        let token = AccessToken::new(token.to_owned());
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

    pub async fn exchange_refresh_token(refresh_token: String) -> ApiResult<RefreshTokenResponse> {
        let client = Self::cached().await?;

        REFRESH_CACHE
            .get_with(refresh_token.clone(), async move { client.exchange_refresh_token_impl(refresh_token).await })
            .await
            .map_err(Into::into)
    }

    async fn exchange_refresh_token_impl(&self, refresh_token: String) -> Result<RefreshTokenResponse, String> {
        let rt = RefreshToken::new(refresh_token);

        match self.core_client.exchange_refresh_token(&rt).request_async(&self.http_client).await {
            Err(err) => {
                error!("Request to exchange_refresh_token endpoint failed: {err}");
                Err(format!("Request to exchange_refresh_token endpoint failed: {err}"))
            }
            Ok(token_response) => {
                let refresh_token = token_response.refresh_token().unwrap_or(&rt).secret();
                let refresh_token_expires_at = self.refresh_token_expiry(Some(refresh_token)).await;
                Ok(RefreshTokenResponse {
                    refresh_token: refresh_token.clone(),
                    access_token: token_response.access_token().secret().clone(),
                    expires_in: token_response.expires_in(),
                    refresh_token_expires_at,
                })
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use openidconnect::{AuthUrl, IssuerUrl, TokenUrl, UserInfoUrl, core::CoreJsonWebKeySet};
    use std::{collections::HashMap, future::ready, io};

    fn client() -> Client {
        static TLS_INIT: std::sync::Once = std::sync::Once::new();
        TLS_INIT.call_once(crate::install_rustls_crypto_provider);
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
        let expires_at = client().refresh_token_expiry_with_client(Some("opaque-refresh-token"), &http_client).await;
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
                client().refresh_token_expiry_with_client(Some("opaque"), &http_client).await,
                None,
                "status={status}, body={body}"
            );
        }
        let http_client = |_: HttpRequest| ready(Err::<HttpResponse, _>(io::Error::other("provider unavailable")));
        assert_eq!(client().refresh_token_expiry_with_client(Some("opaque"), &http_client).await, None);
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
        assert_eq!(client.refresh_token_expiry_with_client(Some("opaque"), &http_client).await, Some(4_000_000_000));
    }

    #[tokio::test]
    async fn skips_introspection_without_endpoint_or_token_and_for_jwt() {
        let http_client = |_: HttpRequest| -> std::future::Ready<Result<HttpResponse, io::Error>> {
            panic!("Introspection should not be called");
        };
        let mut client = client();
        assert_eq!(client.refresh_token_expiry_with_client(None, &http_client).await, None);
        let jwt = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &json!({"exp": 4_000_000_000_i64, "iss": "https://sso.example.com/"}),
            &jsonwebtoken::EncodingKey::from_secret(&[0; 32]).unwrap(),
        )
        .unwrap();
        assert_eq!(client.refresh_token_expiry_with_client(Some(&jwt), &http_client).await, None);
        client.introspection = None;
        assert_eq!(client.refresh_token_expiry_with_client(Some("opaque"), &http_client).await, None);
    }

    #[tokio::test]
    async fn refresh_jwt_uses_expiry_of_the_retained_provider_token() {
        use crate::{
            auth::{self, AuthMethod, AuthTokens, TokenWrapper},
            db::models::{Device, User},
            sso,
            util::get_uuid,
        };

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
                    token => panic!("Unexpected token in refresh exchange: {token}"),
                },
                "/introspect" => match params["token"].as_ref() {
                    "new-token" => r#"{"active":true,"exp":4000000000}"#,
                    "retained-token" => r#"{"active":true,"exp":4100000000}"#,
                    token => panic!("Unexpected token in introspection: {token}"),
                },
                path => panic!("Unexpected request: {path}"),
            };
            response(200, body).unwrap()
        });
        CLIENT_CACHE.insert(CLIENT_CACHE_KEY, client);

        let user = User::new("user@example.com", None);
        let device = Device::new(get_uuid().into(), user.uuid.clone(), "Test device".to_owned(), 0);
        for (incoming, expected, exp) in
            [("old-token", "new-token", 4_000_000_000), ("retained-token", "retained-token", 4_100_000_000)]
        {
            let mut claims = AuthTokens::new(&device, &user, AuthMethod::Sso, None).refresh_claims;
            claims.token = Some(TokenWrapper::Refresh(incoming.to_owned()));
            let tokens = sso::exchange_refresh_token(&device, &user, None, claims).await.unwrap();
            let claims = auth::decode_refresh(&tokens.refresh_token()).unwrap();
            assert_eq!(claims.exp, exp);
            assert!(matches!(claims.token, Some(TokenWrapper::Refresh(token)) if token == expected));
        }
    }
}
