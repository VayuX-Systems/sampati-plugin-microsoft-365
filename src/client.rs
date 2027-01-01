use std::collections::HashSet;
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

pub const DEFAULT_GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";
pub const DEFAULT_LOGIN_BASE_URL: &str = "https://login.microsoftonline.com";

const REQUEST_TIMEOUT: Duration = Duration::from_millis(8000);
const MAX_ATTEMPTS: u32 = 3;
const RETRY_BASE_DELAY_MS: u64 = 150;
const RETRY_MAX_DELAY_MS: u64 = 2000;

#[derive(Debug, Clone)]
pub struct ApiError {
    message: String,
    retryable: bool,
}

impl ApiError {
    fn new(message: String, retryable: bool) -> Self {
        Self { message, retryable }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug, Clone)]
pub struct ApiResponse {
    pub ok: bool,
    pub status: u16,
    pub data: Option<Value>,
}

/// Mirrors the JavaScript SDK `normalizeBaseUrl`: fall back when the raw
/// value is missing or empty, trim whitespace and trailing slashes, and
/// only accept http/https URLs.
pub fn normalize_base_url(raw_url: Option<&str>, fallback: &str) -> Result<String, String> {
    let source = match raw_url {
        Some(value) if !value.is_empty() => value,
        _ => fallback,
    };
    let candidate = source.trim().trim_end_matches('/');
    let Some((scheme, rest)) = candidate.split_once("://") else {
        return Err(format!("Invalid URL: {candidate}"));
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("Unsupported URL protocol '{scheme}:'"));
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() {
        return Err(format!("Invalid URL: {candidate}"));
    }
    Ok(candidate.to_string())
}

/// JavaScript `encodeURIComponent`: everything except
/// `A-Z a-z 0-9 - _ . ! ~ * ' ( )` is percent-encoded.
pub fn encode_uri_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// `application/x-www-form-urlencoded` serialisation as produced by
/// JavaScript `URLSearchParams`: space becomes `+`, and everything except
/// `A-Z a-z 0-9 * - . _` is percent-encoded.
pub fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Mirrors the JavaScript SDK `httpError` message shape.
fn http_error_message(status: u16, label: &str, body_text: &str) -> String {
    let snippet: String = body_text.chars().take(200).collect();
    if snippet.is_empty() {
        format!("{label} failed with HTTP {status}")
    } else {
        format!("{label} failed with HTTP {status}: {snippet}")
    }
}

/// JavaScript `String(value)` for the JSON shapes a token response could
/// carry; only used if `access_token` is truthy but not a string.
fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(|entry| match entry {
                Value::Null => String::new(),
                other => js_string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

pub struct M365Client {
    tenant_id: String,
    client_id: String,
    client_secret: String,
    graph_base_url: String,
    login_base_url: String,
    http: reqwest::Client,
    cached_token: Mutex<Option<String>>,
}

impl M365Client {
    pub fn new(
        tenant_id: String,
        client_id: String,
        client_secret: String,
        graph_base_url: Option<&str>,
        login_base_url: Option<&str>,
    ) -> Result<Self, String> {
        let graph_base_url = normalize_base_url(graph_base_url, DEFAULT_GRAPH_BASE_URL)?;
        let login_base_url = normalize_base_url(login_base_url, DEFAULT_LOGIN_BASE_URL)?;
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // The JavaScript client used `redirect: "error"`: never follow
            // redirects with the client secret or access token attached.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| err.to_string())?;
        Ok(Self {
            tenant_id,
            client_id,
            client_secret,
            graph_base_url,
            login_base_url,
            http,
            cached_token: Mutex::new(None),
        })
    }

    /// OAuth 2.0 client credentials flow against the Entra token endpoint.
    /// The token is cached for the lifetime of the client, and the token
    /// request itself is not retried, matching the JavaScript client.
    async fn get_access_token(&self) -> ApiResult<String> {
        if let Ok(guard) = self.cached_token.lock() {
            if let Some(token) = guard.as_ref() {
                return Ok(token.clone());
            }
        }
        let token_url = format!(
            "{}/{}/oauth2/v2.0/token",
            self.login_base_url,
            encode_uri_component(&self.tenant_id)
        );
        let body = format!(
            "client_id={}&client_secret={}&scope={}&grant_type=client_credentials",
            form_encode(&self.client_id),
            form_encode(&self.client_secret),
            form_encode("https://graph.microsoft.com/.default"),
        );
        let response = self
            .http
            .post(&token_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .map_err(|err| ApiError::new(err.to_string(), false))?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(ApiError::new(
                http_error_message(status, "Microsoft Entra OAuth token", &text),
                false,
            ));
        }
        let data = response
            .json::<Value>()
            .await
            .map_err(|err| ApiError::new(err.to_string(), false))?;
        let token = match data.get("access_token") {
            Some(Value::String(text)) if !text.is_empty() => text.clone(),
            Some(Value::Null) | None => {
                return Err(ApiError::new(
                    "Microsoft Entra token response missing access_token".to_string(),
                    false,
                ));
            }
            Some(Value::Bool(false)) => {
                return Err(ApiError::new(
                    "Microsoft Entra token response missing access_token".to_string(),
                    false,
                ));
            }
            Some(Value::Number(number)) if number.as_f64() == Some(0.0) => {
                return Err(ApiError::new(
                    "Microsoft Entra token response missing access_token".to_string(),
                    false,
                ));
            }
            Some(Value::String(_)) => {
                return Err(ApiError::new(
                    "Microsoft Entra token response missing access_token".to_string(),
                    false,
                ));
            }
            Some(other) => js_string(other),
        };
        if let Ok(mut guard) = self.cached_token.lock() {
            *guard = Some(token.clone());
        }
        Ok(token)
    }

    async fn request_json_once(
        &self,
        url: &str,
        token: &str,
        allow_statuses: &[u16],
    ) -> ApiResult<ApiResponse> {
        let response = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .map_err(|err| {
                // The JavaScript retry policy only retried aborts (timeouts)
                // and HTTP 429/5xx responses, not other network errors.
                let retryable = err.is_timeout();
                ApiError::new(err.to_string(), retryable)
            })?;
        let status = response.status().as_u16();
        if allow_statuses.contains(&status) {
            return Ok(ApiResponse {
                ok: false,
                status,
                data: None,
            });
        }
        if !response.status().is_success() {
            let body = response.text().await.unwrap_or_default();
            let retryable = status == 429 || status >= 500;
            return Err(ApiError::new(
                http_error_message(status, &format!("Microsoft Graph {url}"), &body),
                retryable,
            ));
        }
        let data = response
            .json::<Value>()
            .await
            .map_err(|err| ApiError::new(err.to_string(), false))?;
        Ok(ApiResponse {
            ok: true,
            status,
            data: Some(data),
        })
    }

    async fn request_json(
        &self,
        path_or_url: &str,
        allow_statuses: &[u16],
    ) -> ApiResult<ApiResponse> {
        let token = self.get_access_token().await?;
        let url = if path_or_url.starts_with("http://") || path_or_url.starts_with("https://") {
            path_or_url.to_string()
        } else {
            format!(
                "{}{}{}",
                self.graph_base_url,
                if path_or_url.starts_with('/') {
                    ""
                } else {
                    "/"
                },
                path_or_url
            )
        };
        let mut attempt: u32 = 1;
        loop {
            match self.request_json_once(&url, &token, allow_statuses).await {
                Ok(response) => return Ok(response),
                Err(err) => {
                    if attempt >= MAX_ATTEMPTS || !err.retryable {
                        return Err(err);
                    }
                    let delay_ms =
                        (RETRY_BASE_DELAY_MS * 2u64.pow(attempt - 1)).min(RETRY_MAX_DELAY_MS);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    attempt += 1;
                }
            }
        }
    }

    /// Mirrors the JavaScript SDK `paginateCursor` over Graph
    /// `@odata.nextLink` cursors, including loop detection.
    async fn paginate(&self, path: &str, max_pages: usize) -> ApiResult<Vec<Value>> {
        let max_pages = max_pages.max(1);
        let mut items: Vec<Value> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;
        for _ in 0..max_pages {
            let response = self
                .request_json(cursor.as_deref().unwrap_or(path), &[])
                .await?;
            let data = response.data.as_ref();
            if let Some(page_items) = data
                .and_then(|value| value.get("value"))
                .and_then(Value::as_array)
            {
                items.extend(page_items.iter().cloned());
            }
            let next_cursor = match data.and_then(|value| value.get("@odata.nextLink")) {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) if text.is_empty() => None,
                Some(Value::String(text)) => Some(text.clone()),
                Some(Value::Bool(false)) => None,
                Some(Value::Number(number)) if number.as_f64() == Some(0.0) => None,
                Some(other) => Some(js_string(other)),
            };
            let Some(next_cursor) = next_cursor else {
                return Ok(items);
            };
            if seen.contains(&next_cursor) {
                return Err(ApiError::new(
                    format!("Pagination loop detected on cursor '{next_cursor}'"),
                    false,
                ));
            }
            seen.insert(next_cursor.clone());
            cursor = Some(next_cursor);
        }
        Err(ApiError::new(
            format!("Pagination exceeded maxPages={max_pages}"),
            false,
        ))
    }

    pub async fn get_organization(&self) -> ApiResult<ApiResponse> {
        self.request_json("/organization?$select=id,displayName", &[])
            .await
    }

    pub async fn list_users(&self) -> ApiResult<Vec<Value>> {
        self.paginate(
            "/users?$select=id,userType,accountEnabled,signInActivity&$top=100",
            5,
        )
        .await
    }

    pub async fn list_mfa_registrations(&self) -> ApiResult<ApiResponse> {
        self.request_json(
            "/reports/authenticationMethods/userRegistrationDetails?$top=100",
            &[403, 404],
        )
        .await
    }

    pub async fn list_conditional_access_policies(&self) -> ApiResult<ApiResponse> {
        self.request_json("/identity/conditionalAccess/policies", &[403, 404])
            .await
    }

    pub async fn get_sharepoint_settings(&self) -> ApiResult<ApiResponse> {
        self.request_json("/admin/sharepoint/settings", &[403, 404])
            .await
    }

    pub async fn list_directory_audits(&self) -> ApiResult<ApiResponse> {
        self.request_json(
            "/auditLogs/directoryAudits?$top=50&$select=id,activityDateTime,category,activityDisplayName,result",
            &[403, 404],
        )
        .await
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Spawns a tiny local HTTP server. The handler receives the request
    /// path (including query string) and returns (status, JSON body).
    /// Returns the server base URL to inject via config and the raw
    /// requests (headers and body) received so far.
    pub fn spawn_mock_server<F>(handler: F) -> (String, Arc<Mutex<Vec<String>>>)
    where
        F: Fn(&str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let port = listener.local_addr().expect("mock server addr").port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let handler = Arc::clone(&handler);
                let recorded = Arc::clone(&recorded);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(cloned) => cloned,
                        Err(_) => return,
                    });
                    let mut raw_request = String::new();
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        return;
                    }
                    raw_request.push_str(&request_line);
                    let mut content_length: usize = 0;
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) => break,
                            Ok(_) => {
                                let done = line == "\r\n" || line == "\n";
                                if let Some((name, value)) = line.split_once(':') {
                                    if name.trim().eq_ignore_ascii_case("content-length") {
                                        content_length = value.trim().parse().unwrap_or_default();
                                    }
                                }
                                raw_request.push_str(&line);
                                if done {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if content_length > 0 {
                        let mut body = vec![0u8; content_length];
                        if reader.read_exact(&mut body).is_ok() {
                            raw_request.push_str(&String::from_utf8_lossy(&body));
                        }
                    }
                    if let Ok(mut guard) = recorded.lock() {
                        guard.push(raw_request);
                    }
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let (status, body) = handler(&path);
                    let response = format!(
                        "HTTP/1.1 {status} Mock\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), requests)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::spawn_mock_server;
    use super::*;

    fn mock_client(base_url: &str) -> M365Client {
        M365Client::new(
            "tid-1".to_string(),
            "cid-1".to_string(),
            "client-secret-value".to_string(),
            Some(&format!("{base_url}/v1.0")),
            Some(base_url),
        )
        .expect("client")
    }

    #[test]
    fn normalize_base_url_defaults_and_trims() {
        assert_eq!(
            normalize_base_url(None, DEFAULT_GRAPH_BASE_URL).expect("default"),
            DEFAULT_GRAPH_BASE_URL
        );
        assert_eq!(
            normalize_base_url(Some(""), DEFAULT_LOGIN_BASE_URL).expect("empty"),
            DEFAULT_LOGIN_BASE_URL
        );
        assert_eq!(
            normalize_base_url(
                Some("https://graph.microsoft.com/v1.0///"),
                DEFAULT_GRAPH_BASE_URL
            )
            .expect("trailing slashes"),
            DEFAULT_GRAPH_BASE_URL
        );
    }

    #[test]
    fn normalize_base_url_rejects_unsupported_protocol() {
        let err = normalize_base_url(
            Some("ftp://graph.microsoft.com/v1.0"),
            DEFAULT_GRAPH_BASE_URL,
        )
        .expect_err("ftp must be rejected");
        assert_eq!(err, "Unsupported URL protocol 'ftp:'");
    }

    #[test]
    fn encoders_match_javascript() {
        assert_eq!(
            encode_uri_component("tenant id/with+chars"),
            "tenant%20id%2Fwith%2Bchars"
        );
        assert_eq!(
            form_encode("https://graph.microsoft.com/.default"),
            "https%3A%2F%2Fgraph.microsoft.com%2F.default"
        );
        assert_eq!(form_encode("a b+c"), "a+b%2Bc");
    }

    #[tokio::test]
    async fn token_is_fetched_once_and_sent_as_bearer() {
        let (base_url, requests) = spawn_mock_server(|path| {
            if path.contains("/oauth2/v2.0/token") {
                (200, "{\"access_token\":\"tok-mock-123\"}".to_string())
            } else {
                (200, "{\"value\":[]}".to_string())
            }
        });
        let client = mock_client(&base_url);
        client.get_organization().await.expect("first call");
        client.get_organization().await.expect("second call");
        let recorded = requests.lock().expect("requests");
        let token_requests: Vec<&String> = recorded
            .iter()
            .filter(|request| request.contains("/oauth2/v2.0/token"))
            .collect();
        assert_eq!(token_requests.len(), 1, "token must be cached");
        assert!(token_requests[0].contains("grant_type=client_credentials"));
        assert!(token_requests[0].contains("scope=https%3A%2F%2Fgraph.microsoft.com%2F.default"));
        assert!(token_requests[0].contains("client_id=cid-1"));
        assert!(recorded
            .iter()
            .filter(|request| request.contains("/organization"))
            .all(|request| request.contains("authorization: Bearer tok-mock-123")));
    }

    #[tokio::test]
    async fn token_http_error_uses_entra_label() {
        let (base_url, _requests) =
            spawn_mock_server(|_path| (401, "{\"error\":\"invalid_client\"}".to_string()));
        let client = mock_client(&base_url);
        let err = client
            .get_organization()
            .await
            .expect_err("bad credentials must fail");
        assert!(err
            .to_string()
            .contains("Microsoft Entra OAuth token failed with HTTP 401"));
        assert!(err.to_string().contains("invalid_client"));
    }

    #[tokio::test]
    async fn token_response_without_access_token_fails() {
        let (base_url, _requests) =
            spawn_mock_server(|_path| (200, "{\"token_type\":\"Bearer\"}".to_string()));
        let client = mock_client(&base_url);
        let err = client
            .get_organization()
            .await
            .expect_err("missing token must fail");
        assert_eq!(
            err.to_string(),
            "Microsoft Entra token response missing access_token"
        );
    }

    #[tokio::test]
    async fn allowed_status_returns_not_ok_without_error() {
        let (base_url, _requests) = spawn_mock_server(|path| {
            if path.contains("/oauth2/v2.0/token") {
                (200, "{\"access_token\":\"tok-mock-123\"}".to_string())
            } else {
                (403, "{\"error\":\"forbidden\"}".to_string())
            }
        });
        let client = mock_client(&base_url);
        let response = client
            .list_mfa_registrations()
            .await
            .expect("allowed status");
        assert!(!response.ok);
        assert_eq!(response.status, 403);
        assert!(response.data.is_none());
    }

    #[tokio::test]
    async fn graph_http_error_includes_url_and_is_not_retried_on_401() {
        let (base_url, requests) = spawn_mock_server(|path| {
            if path.contains("/oauth2/v2.0/token") {
                (200, "{\"access_token\":\"tok-mock-123\"}".to_string())
            } else {
                (401, "{\"error\":\"bad auth\"}".to_string())
            }
        });
        let client = mock_client(&base_url);
        let err = client.get_organization().await.expect_err("401 must fail");
        assert!(err.to_string().contains("failed with HTTP 401"));
        assert!(err.to_string().contains("/organization"));
        assert!(err.to_string().contains("bad auth"));
        let graph_requests = requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|request| request.contains("/organization"))
            .count();
        assert_eq!(graph_requests, 1);
    }

    #[tokio::test]
    async fn graph_server_errors_are_retried_three_times() {
        let (base_url, requests) = spawn_mock_server(|path| {
            if path.contains("/oauth2/v2.0/token") {
                (200, "{\"access_token\":\"tok-mock-123\"}".to_string())
            } else {
                (500, "{\"error\":\"boom\"}".to_string())
            }
        });
        let client = mock_client(&base_url);
        let err = client.get_organization().await.expect_err("500 must fail");
        assert!(err.to_string().contains("failed with HTTP 500"));
        let graph_requests = requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|request| request.contains("/organization"))
            .count();
        assert_eq!(graph_requests, 3);
    }

    #[tokio::test]
    async fn list_users_follows_next_link() {
        let (base_url, _requests) = spawn_mock_server(|path| {
            if path.contains("/oauth2/v2.0/token") {
                (200, "{\"access_token\":\"tok-mock-123\"}".to_string())
            } else if path.contains("skiptoken=page2") {
                (
                    200,
                    "{\"value\":[{\"id\":\"u2\",\"userType\":\"Guest\",\"accountEnabled\":true}]}"
                        .to_string(),
                )
            } else {
                (
                    200,
                    "{\"value\":[{\"id\":\"u1\",\"userType\":\"Member\",\"accountEnabled\":true}],\"@odata.nextLink\":\"/users?$skiptoken=page2\"}"
                        .to_string(),
                )
            }
        });
        let client = mock_client(&base_url);
        let users = client.list_users().await.expect("users");
        assert_eq!(users.len(), 2);
        assert_eq!(users[1].get("id").and_then(Value::as_str), Some("u2"));
    }

    #[tokio::test]
    async fn list_users_detects_pagination_loop() {
        let (base_url, _requests) = spawn_mock_server(|path| {
            if path.contains("/oauth2/v2.0/token") {
                (200, "{\"access_token\":\"tok-mock-123\"}".to_string())
            } else {
                (
                    200,
                    "{\"value\":[],\"@odata.nextLink\":\"/users?$skiptoken=same\"}".to_string(),
                )
            }
        });
        let client = mock_client(&base_url);
        let err = client.list_users().await.expect_err("loop must fail");
        assert!(err.to_string().contains("Pagination loop detected"));
    }
}
