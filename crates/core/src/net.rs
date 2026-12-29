//! The tool's only way out to the network: HTTPS to a fixed list of hosts
//! (SPEC §11.1). In Basic nothing about the user is sent; the requests
//! download public data, such as the breach catalog. The opt-in Gmail
//! connection ([`Http`]) sends its sign-in to Google only: forms (tokens) go
//! to Google's token host, access tokens to the Gmail API, nowhere else.
//!
//! The allow-list is checked on every request and on every redirect, so a
//! redirect can't lead the tool anywhere else.

use std::io::Read;
use std::time::Duration;

use reqwest::Url;
use reqwest::blocking::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use reqwest::redirect::Policy;
use reqwest::tls::Version;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::output::ErrorCode;

/// The only hosts the tool connects to (exact names, no subdomains): Have I
/// Been Pwned's breach catalog, GDELT's news index for the opt-in news
/// check, and Google's token service and Gmail API for the opt-in Gmail
/// connection.
pub const ALLOWED_HOSTS: [&str; 4] = [
    "haveibeenpwned.com",
    "api.gdeltproject.org",
    TOKEN_HOST,
    GMAIL_HOST,
];

/// The only host forms are posted to: they carry the Gmail sign-in.
pub const TOKEN_HOST: &str = "oauth2.googleapis.com";

/// The only host access tokens are sent to.
pub const GMAIL_HOST: &str = "gmail.googleapis.com";

/// Sent with every request; HIBP requires one that names the client.
pub const USER_AGENT: &str = concat!(
    "AccountSweep/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/Iioneua/AccountSweep)"
);

/// Largest response body accepted (the breach catalog is a few MB).
pub const MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;

const TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: usize = 3;

fn network_error(message: impl Into<String>) -> Error {
    Error::coded(ErrorCode::Network, message)
}

/// Whether the tool may request `url`: HTTPS, no user name or password, the
/// default port, and a host on [`ALLOWED_HOSTS`].
pub fn check_url(url: &str) -> Result<Url> {
    let parsed = Url::parse(url).map_err(|_| network_error("not a valid URL"))?;
    let host = parsed.host_str().unwrap_or_default();
    let allowed = parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && ALLOWED_HOSTS.contains(&host);
    if !allowed {
        return Err(network_error(format!(
            "refused to connect to '{host}': only HTTPS to {} is allowed",
            ALLOWED_HOSTS.join(", ")
        )));
    }
    Ok(parsed)
}

/// Something that can download a URL. The real one is [`Https`]; tests use
/// recorded data instead, so they never touch the network.
pub trait Fetch {
    /// The body of a successful GET of `url`.
    fn get(&self, url: &str) -> Result<Vec<u8>>;
}

/// A request that carries a secret: a form (POST, to [`TOKEN_HOST`] only)
/// or an access token (GET, to [`GMAIL_HOST`] only).
pub enum Request<'a> {
    /// Send a URL-encoded form.
    Form {
        /// Where to.
        url: &'a str,
        /// The encoded form.
        body: &'a [u8],
    },
    /// Read something with an access token.
    Read {
        /// What to read.
        url: &'a str,
        /// The access token.
        token: &'a SecretString,
    },
}

/// An answer, whatever its status.
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Seconds the server asked to wait (`Retry-After`), if it did.
    pub retry_after: Option<u64>,
    /// The body (may hold tokens, so it is wiped when dropped).
    pub body: Zeroizing<Vec<u8>>,
}

/// Something that can send a [`Request`]. The real one is [`Https`]; tests
/// use a made-up Google instead.
pub trait Http {
    /// Send it. An error status is an answer, not an `Err`.
    fn send(&self, request: &Request<'_>) -> Result<Response>;
}

/// The URL of a request, if it may be sent there.
pub fn check_request(request: &Request<'_>) -> Result<Url> {
    let (url, host) = match request {
        Request::Form { url, .. } => (url, TOKEN_HOST),
        Request::Read { url, .. } => (url, GMAIL_HOST),
    };
    let url = check_url(url)?;
    if url.host_str() != Some(host) {
        return Err(network_error(format!(
            "refused to send a Gmail sign-in anywhere but {host}"
        )));
    }
    Ok(url)
}

/// HTTPS client: rustls with the operating system's certificate store,
/// TLS 1.2 or newer, certificate checks always on.
pub struct Https {
    client: Client,
    /// For requests with secrets: never follows a redirect.
    direct: Client,
}

impl Https {
    /// Build the client.
    pub fn new() -> Result<Self> {
        let redirects = Policy::custom(|attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                attempt.stop()
            } else if check_url(attempt.url().as_str()).is_ok() {
                attempt.follow()
            } else {
                attempt.stop()
            }
        });
        let build = |policy: Policy| {
            Client::builder()
                .user_agent(USER_AGENT)
                .https_only(true)
                .min_tls_version(Version::TLS_1_2)
                .timeout(TIMEOUT)
                .redirect(policy)
                .build()
                .map_err(|e| network_error(format!("could not set up HTTPS: {e}")))
        };
        Ok(Https {
            client: build(redirects)?,
            direct: build(Policy::none())?,
        })
    }
}

/// Read a body of at most [`MAX_RESPONSE_BYTES`].
fn read_body(response: reqwest::blocking::Response, host: &str) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    response
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|e| network_error(format!("download from {host} failed: {e}")))?;
    if body.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(network_error(format!(
            "{host} sent more than {MAX_RESPONSE_BYTES} bytes"
        )));
    }
    Ok(body)
}

impl Http for Https {
    fn send(&self, request: &Request<'_>) -> Result<Response> {
        let url = check_request(request)?;
        let host = url.host_str().unwrap_or_default().to_string();
        let builder = match request {
            Request::Form { body, .. } => self
                .direct
                .post(url)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(body.to_vec()),
            Request::Read { token, .. } => {
                let value = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
                let mut value = HeaderValue::from_str(&value)
                    .map_err(|_| network_error("the access token from Google is unreadable"))?;
                value.set_sensitive(true);
                self.direct.get(url).header(AUTHORIZATION, value)
            }
        };
        // `without_url`: Gmail URLs hold message ids, which errors shouldn't.
        let response = builder
            .send()
            .map_err(|e| network_error(format!("could not reach {host}: {}", e.without_url())))?;
        Ok(Response {
            status: response.status().as_u16(),
            retry_after: response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse().ok()),
            body: Zeroizing::new(read_body(response, &host)?),
        })
    }
}

impl Fetch for Https {
    fn get(&self, url: &str) -> Result<Vec<u8>> {
        let url = check_url(url)?;
        let host = url.host_str().unwrap_or_default().to_string();
        let response = self
            .client
            .get(url)
            .send()
            .map_err(|e| network_error(format!("could not reach {host}: {e}")))?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::HttpStatus {
                host,
                status: status.as_u16(),
                reason: status.canonical_reason().unwrap_or("error").to_string(),
            });
        }
        read_body(response, &host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_only_https_to_listed_hosts() {
        assert!(check_url("https://haveibeenpwned.com/api/v3/breaches").is_ok());
        assert!(check_url("https://HaveIBeenPwned.com/api/v3/breaches").is_ok());
        assert!(check_url("https://api.gdeltproject.org/api/v2/doc/doc?query=x").is_ok());
        for refused in [
            "http://haveibeenpwned.com/api/v3/breaches",
            "https://example.com/",
            "https://api.haveibeenpwned.com.example.com/",
            "https://evil.haveibeenpwned.com/",
            "https://haveibeenpwned.com.example/",
            "https://haveibeenpwned.com:8443/",
            "https://user@haveibeenpwned.com/",
            "https://haveibeenpwned.com@example.com/",
            "https://203.0.113.7/",
            "ftp://haveibeenpwned.com/",
            "http://api.gdeltproject.org/api/v2/doc/doc",
            "https://gdeltproject.org/",
            "https://evil.api.gdeltproject.org/",
            "file:///etc/passwd",
            "not a url",
        ] {
            let err = check_url(refused).expect_err(refused);
            assert_eq!(err.code(), ErrorCode::Network, "{refused}");
        }
    }

    #[test]
    fn refuses_other_hosts_before_connecting() {
        let https = Https::new().expect("client");
        // Refused by the allow-list, so no connection is attempted.
        let err = https.get("https://example.com/").expect_err("refused");
        assert!(err.to_string().contains("refused"), "{err}");
    }

    #[test]
    fn secrets_go_only_to_their_google_host() {
        let token = SecretString::from("not-a-real-token");
        let read = |url| check_request(&Request::Read { url, token: &token });
        let form = |url| check_request(&Request::Form { url, body: b"a=b" });
        assert!(read("https://gmail.googleapis.com/gmail/v1/users/me/profile").is_ok());
        assert!(form("https://oauth2.googleapis.com/token").is_ok());
        for elsewhere in [
            "https://haveibeenpwned.com/api/v3/breaches",
            "https://api.gdeltproject.org/api/v2/doc/doc",
            "https://www.googleapis.com/gmail/v1/users/me/profile",
            "http://gmail.googleapis.com/",
            "https://example.com/",
        ] {
            assert!(read(elsewhere).is_err(), "{elsewhere}");
            assert!(form(elsewhere).is_err(), "{elsewhere}");
        }
        assert!(read("https://oauth2.googleapis.com/token").is_err());
        assert!(form("https://gmail.googleapis.com/gmail/v1/users/me/profile").is_err());
    }

    #[test]
    fn user_agent_names_the_tool() {
        assert!(USER_AGENT.starts_with("AccountSweep/"));
    }
}
