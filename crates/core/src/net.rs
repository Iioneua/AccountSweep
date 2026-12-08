//! The tool's only way out to the network: HTTPS GETs to a fixed list of
//! hosts (SPEC §11.1). Nothing about the user is ever sent; the requests
//! download public data, such as the breach catalog.
//!
//! The allow-list is checked on every request and on every redirect, so a
//! redirect can't lead the tool anywhere else.

use std::io::Read;
use std::time::Duration;

use reqwest::Url;
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use reqwest::tls::Version;

use crate::error::{Error, Result};
use crate::output::ErrorCode;

/// The only hosts the tool connects to (exact names, no subdomains): Have I
/// Been Pwned's breach catalog, and GDELT's news index for the opt-in news
/// check.
pub const ALLOWED_HOSTS: [&str; 2] = ["haveibeenpwned.com", "api.gdeltproject.org"];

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

/// HTTPS client: rustls with the operating system's certificate store,
/// TLS 1.2 or newer, certificate checks always on.
pub struct Https {
    client: Client,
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
        let client = Client::builder()
            .user_agent(USER_AGENT)
            .https_only(true)
            .min_tls_version(Version::TLS_1_2)
            .timeout(TIMEOUT)
            .redirect(redirects)
            .build()
            .map_err(|e| network_error(format!("could not set up HTTPS: {e}")))?;
        Ok(Https { client })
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
    fn user_agent_names_the_tool() {
        assert!(USER_AGENT.starts_with("AccountSweep/"));
    }
}
