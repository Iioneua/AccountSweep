//! The tool's own Gmail connection (Advanced): sign-in, access and removal.
//!
//! The user signs in to Google in their own browser with an OAuth client
//! they created; the answer comes back on `127.0.0.1` (OAuth for native
//! apps, RFC 8252, with PKCE S256 and a `state` check). The only permission
//! asked for is `gmail.metadata`: headers and labels, never message text.
//! The refresh token goes to the system keychain, access tokens stay in
//! memory, and neither is ever printed.
//!
//! Nothing here depends on the command line or an AI agent: a desktop app
//! can call [`sign_in`] with its own way to open a browser and to cancel.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use oauth2::basic::{BasicClient, BasicErrorResponseType, BasicRequestTokenError};
use oauth2::{
    AuthType, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, HttpRequest,
    HttpResponse, PkceCodeChallenge, RedirectUrl, RefreshToken, Scope, TokenResponse, TokenUrl,
};
use reqwest::Url;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::audit::{Event, NewEntry};
use crate::error::{Error, Result};
use crate::net::{Http, Request};
use crate::output::ErrorCode;
use crate::secrets::{SecretName, SecretStore};
use crate::store::Store;

/// The only permission asked for: headers and labels, never message text.
pub const SCOPE: &str = "https://www.googleapis.com/auth/gmail.metadata";

/// Where the user can see and remove the connection themselves.
pub const CONNECTIONS_URL: &str = "https://myaccount.google.com/connections";

const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";

/// How long the user has to finish signing in.
pub const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);

/// `meta` key: when the user connected Gmail (RFC 3339).
const CONNECTED_AT: &str = "gmail_connected_at";
/// `meta` key: set when Google no longer accepts the stored sign-in.
const ENDED: &str = "gmail_sign_in_ended";

/// Largest request read from the browser on the loopback address.
const MAX_CALLBACK_BYTES: usize = 8 * 1024;
/// Largest client file accepted (a real one is under 1 KB).
pub const MAX_CLIENT_FILE_BYTES: usize = 16 * 1024;

/// Where the tool's own Gmail connection stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    /// Never set up, or removed.
    None,
    /// Set up, and working when last used.
    Connected,
    /// Set up, but Google no longer accepts it: the user must sign in again.
    Ended,
}

/// Where the connection stands, as last known (nothing is asked of Google).
pub fn connection(store: &Store) -> Result<Connection> {
    Ok(if store.meta_value(CONNECTED_AT)?.is_none() {
        Connection::None
    } else if store.meta_value(ENDED)?.is_some() {
        Connection::Ended
    } else {
        Connection::Connected
    })
}

/// When the user last signed in (RFC 3339).
pub fn connected_at(store: &Store) -> Result<Option<String>> {
    store.meta_value(CONNECTED_AT)
}

fn sign_in_required(message: impl Into<String>) -> Error {
    Error::coded(ErrorCode::SignInRequired, message)
}

fn network(message: impl Into<String>) -> Error {
    Error::coded(ErrorCode::Network, message)
}

/// A Google OAuth client of type "Desktop app".
#[derive(Clone)]
pub struct OAuthClient {
    id: String,
    /// Google gives desktop clients one, though it can't be kept secret in
    /// an installed program; PKCE is what protects the sign-in.
    secret: Option<SecretString>,
}

impl OAuthClient {
    /// A client with this id and, if it has one, secret.
    pub fn new(id: &str, secret: Option<SecretString>) -> Result<Self> {
        let valid = id.len() <= 200
            && id.ends_with(".apps.googleusercontent.com")
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
        if !valid {
            return Err(Error::coded(
                ErrorCode::Usage,
                "that isn't a Google OAuth client id (they end in .apps.googleusercontent.com)",
            ));
        }
        Ok(OAuthClient {
            id: id.into(),
            secret,
        })
    }

    /// Read the JSON file Google offers when the client is created. Errors
    /// never show what the file holds.
    pub fn from_file(json: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct File {
            installed: Option<Keys>,
            web: Option<serde::de::IgnoredAny>,
        }
        #[derive(Deserialize)]
        struct Keys {
            client_id: String,
            client_secret: Option<SecretString>,
        }
        let usage = |m: &str| Error::coded(ErrorCode::Usage, m);
        let file: File = serde_json::from_slice(json).map_err(|_| {
            usage("that file isn't the OAuth client JSON that Google Cloud offers for download")
        })?;
        match (file.installed, file.web) {
            (Some(k), _) => OAuthClient::new(&k.client_id, k.client_secret),
            (None, Some(_)) => Err(usage(
                "that OAuth client is of type \"Web application\"; create one of type \"Desktop app\"",
            )),
            (None, None) => Err(usage(
                "that file isn't the JSON of an OAuth client of type \"Desktop app\"",
            )),
        }
    }

    fn to_secret(&self) -> SecretString {
        let secret = self.secret.as_ref().map_or("", |s| s.expose_secret());
        SecretString::from(format!("{}\n{secret}", self.id))
    }

    fn from_secret(stored: &SecretString) -> Result<Self> {
        let (id, secret) = stored
            .expose_secret()
            .split_once('\n')
            .unwrap_or((stored.expose_secret(), ""));
        OAuthClient::new(id, (!secret.is_empty()).then(|| SecretString::from(secret)))
    }
}

/// The OAuth client stored by an earlier sign-in.
pub fn stored_client(secrets: &dyn SecretStore) -> Result<Option<OAuthClient>> {
    secrets
        .get(SecretName::GmailClient)?
        .map(|s| OAuthClient::from_secret(&s))
        .transpose()
}

/// Send one of `oauth2`'s requests through the tool's own network layer
/// (allow-list, no redirects).
fn send(http: &dyn Http, request: HttpRequest) -> Result<HttpResponse> {
    let url = request.uri().to_string();
    let body = Zeroizing::new(request.into_body());
    let answer = http.send(&Request::Form {
        url: &url,
        body: &body,
    })?;
    let mut response = HttpResponse::new(answer.body.to_vec());
    *response.status_mut() = answer
        .status
        .try_into()
        .map_err(|_| network("Google answered with an unreadable status"))?;
    // `oauth2` checks the type only if there is one; the body is parsed
    // strictly either way.
    Ok(response)
}

type Configured = oauth2::basic::BasicClient<
    oauth2::EndpointSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointSet,
>;

fn configured(client: &OAuthClient) -> Result<Configured> {
    let bad = |_| Error::coded(ErrorCode::Internal, "invalid built-in Google address");
    let mut c =
        BasicClient::new(ClientId::new(client.id.clone())).set_auth_type(AuthType::RequestBody);
    if let Some(s) = &client.secret {
        c = c.set_client_secret(ClientSecret::new(s.expose_secret().to_string()));
    }
    Ok(c.set_auth_uri(AuthUrl::new(AUTH_URL.into()).map_err(bad)?)
        .set_token_uri(TokenUrl::new(TOKEN_URL.into()).map_err(bad)?))
}

/// What a refused token request means. Google's own text isn't repeated.
fn token_error(e: BasicRequestTokenError<Error>) -> Error {
    match e {
        BasicRequestTokenError::Request(e) => e,
        BasicRequestTokenError::ServerResponse(r) => match r.error() {
            BasicErrorResponseType::InvalidGrant => sign_in_required(
                "your Gmail sign-in has ended (Google ends it after 7 days while your OAuth client is in testing). Sign in again with `accountsweep auth gmail`",
            ),
            BasicErrorResponseType::InvalidClient | BasicErrorResponseType::UnauthorizedClient => {
                sign_in_required(
                    "Google doesn't accept your OAuth client: it may have been deleted or its secret changed. Download its JSON file again and run `accountsweep auth gmail --client <file>`",
                )
            }
            other => network(format!(
                "Google refused the sign-in ({})",
                short(other.as_ref())
            )),
        },
        _ => network("Google's answer to the sign-in could not be read"),
    }
}

/// An error code from outside, cut to harmless characters.
fn short(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(40)
        .collect()
}

/// Whether the permission granted is exactly the one asked for.
fn check_scope(scopes: Option<&Vec<Scope>>) -> Result<()> {
    // Google lists what was granted, since the user can untick it. No list
    // means exactly what was asked for (RFC 6749 §5.1).
    if scopes.is_none_or(|s| s.iter().any(|s| s.as_str() == SCOPE)) {
        return Ok(());
    }
    Err(sign_in_required(
        "you signed in, but didn't allow access to your email metadata, so nothing can be scanned. Run `accountsweep auth gmail` again and tick that box",
    ))
}

const DONE_PAGE: &str = "You're signed in. You can close this tab and go back to AccountSweep.";
const FAILED_PAGE: &str = "The sign-in didn't work. Go back to AccountSweep to see why.";

fn reply(stream: &mut TcpStream, status: &str, text: &str) {
    let page = format!(
        "<!DOCTYPE html><html lang=\"en\"><meta charset=\"utf-8\"><title>AccountSweep</title><p>{text}</p></html>"
    );
    // The browser may be gone already; the sign-in doesn't depend on this.
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nContent-Security-Policy: default-src 'none'\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
}

/// The path and query of a GET request, or `None`.
fn read_target(stream: &mut TcpStream) -> Option<Zeroizing<String>> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut data = Zeroizing::new(Vec::with_capacity(MAX_CALLBACK_BYTES));
    let mut buf = Zeroizing::new([0u8; 1024]);
    while !data.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut buf[..]).ok()?;
        if n == 0 || data.len() + n > MAX_CALLBACK_BYTES {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    }
    let text = std::str::from_utf8(&data).ok()?;
    let mut parts = text.lines().next()?.split(' ');
    (parts.next() == Some("GET")).then_some(())?;
    parts.next().map(|t| Zeroizing::new(t.to_string()))
}

/// What the browser brought back.
enum Callback {
    Code(AuthorizationCode),
    Refused(String),
}

/// Read a callback; `None` when the request isn't Google's answer to this
/// sign-in (another path, no or a wrong `state`), which is then ignored.
fn parse_callback(target: &str, state: &CsrfToken) -> Option<Callback> {
    let url = Url::parse("http://127.0.0.1").ok()?.join(target).ok()?;
    if url.path() != "/" {
        return None;
    }
    let value = |name: &str| {
        url.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    if value("state")? != *state.secret() {
        return None;
    }
    if let Some(e) = value("error") {
        return Some(Callback::Refused(short(&e)));
    }
    value("code").map(|c| Callback::Code(AuthorizationCode::new(c)))
}

/// Wait for Google's answer on the loopback address.
fn wait_for_callback(
    listener: &TcpListener,
    state: &CsrfToken,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<(AuthorizationCode, TcpStream)> {
    listener.set_nonblocking(true)?;
    let start = Instant::now();
    loop {
        if cancelled() {
            return Err(sign_in_required("the sign-in was cancelled"));
        }
        if start.elapsed() >= timeout {
            return Err(sign_in_required(
                "nobody finished signing in within 5 minutes; run `accountsweep auth gmail` to try again",
            ));
        }
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        match read_target(&mut stream).and_then(|t| parse_callback(&t, state)) {
            Some(Callback::Code(code)) => return Ok((code, stream)),
            Some(Callback::Refused(why)) => {
                reply(&mut stream, "200 OK", FAILED_PAGE);
                return Err(sign_in_required(if why == "access_denied" {
                    "you didn't allow the access, so Gmail isn't connected".to_string()
                } else {
                    format!("Google refused the sign-in ({why})")
                }));
            }
            None => reply(&mut stream, "404 Not Found", "Nothing here."),
        }
    }
}

/// Sign in: `open` gets the Google address to open in the user's browser,
/// `cancelled` is asked regularly whether to stop waiting. On success the
/// client and the refresh token are in `secrets`, and the connection is
/// recorded in `store`.
pub fn sign_in(
    store: &Store,
    secrets: &dyn SecretStore,
    http: &dyn Http,
    client: &OAuthClient,
    open: &mut dyn FnMut(&str) -> Result<()>,
    cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let redirect = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
    let oauth = configured(client)?.set_redirect_uri(
        RedirectUrl::new(redirect)
            .map_err(|_| Error::coded(ErrorCode::Internal, "invalid loopback address"))?,
    );
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, state) = oauth
        .authorize_url(CsrfToken::new_random)
        .add_scope(Scope::new(SCOPE.into()))
        .set_pkce_challenge(challenge)
        // A refresh token every time, also when signing in again.
        .add_extra_param("access_type", "offline")
        .add_extra_param("prompt", "consent")
        .url();
    open(url.as_str())?;
    let (code, mut stream) = wait_for_callback(&listener, &state, SIGN_IN_TIMEOUT, cancelled)?;
    let outcome = oauth
        .exchange_code(code)
        .set_pkce_verifier(verifier)
        .request(&|r| send(http, r))
        .map_err(token_error)
        .and_then(|token| {
            check_scope(token.scopes())?;
            let refresh = token
                .refresh_token()
                .map(|t| SecretString::from(t.secret().clone()))
                .ok_or_else(|| network("Google gave no lasting sign-in; try again"))?;
            if let Err(e) = secrets
                .set(SecretName::GmailClient, &client.to_secret())
                .and_then(|()| secrets.set(SecretName::GmailRefreshToken, &refresh))
            {
                // Don't leave access behind that nobody holds.
                revoke(http, &refresh);
                return Err(e);
            }
            crate::gmail_scan::forget_position(store)?;
            store.set_meta_value(CONNECTED_AT, Some(&crate::store::now()))?;
            store.set_meta_value(ENDED, None)?;
            store.log(&[NewEntry::event(Event::GmailConnected)])
        });
    let page = if outcome.is_ok() {
        DONE_PAGE
    } else {
        FAILED_PAGE
    };
    reply(&mut stream, "200 OK", page);
    outcome
}

/// A new access token from the stored sign-in. If Google no longer accepts
/// it, that is recorded, so the sweep asks the user to sign in again.
pub fn access_token(
    store: &Store,
    secrets: &dyn SecretStore,
    http: &dyn Http,
) -> Result<SecretString> {
    let not_connected = || {
        sign_in_required("the tool isn't connected to your Gmail; run `accountsweep auth gmail`")
    };
    if connection(store)? == Connection::None {
        return Err(not_connected());
    }
    let (Some(client), Some(refresh)) = (
        stored_client(secrets)?,
        secrets.get(SecretName::GmailRefreshToken)?,
    ) else {
        mark_ended(store)?;
        return Err(not_connected());
    };
    let refresh = RefreshToken::new(refresh.expose_secret().to_string());
    match configured(&client)?
        .exchange_refresh_token(&refresh)
        .request(&|r| send(http, r))
        .map_err(token_error)
    {
        Ok(token) => {
            store.set_meta_value(ENDED, None)?;
            Ok(SecretString::from(token.access_token().secret().clone()))
        }
        Err(e) => {
            if e.code() == ErrorCode::SignInRequired {
                mark_ended(store)?;
            }
            Err(e)
        }
    }
}

/// Tell Google to end a sign-in. Returns whether it confirmed.
fn revoke(http: &dyn Http, token: &SecretString) -> bool {
    let body = Zeroizing::new(
        Url::parse_with_params("https://localhost/", [("token", token.expose_secret())])
            .ok()
            .and_then(|u| u.query().map(String::from))
            .unwrap_or_default(),
    );
    // 400: Google doesn't know the token any more (it had ended).
    http.send(&Request::Form {
        url: REVOKE_URL,
        body: body.as_bytes(),
    })
    .is_ok_and(|r| r.status == 200 || r.status == 400)
}

/// Record that Google no longer accepts the sign-in.
pub(crate) fn mark_ended(store: &Store) -> Result<()> {
    store.set_meta_value(ENDED, Some("yes"))
}

/// Remove the sign-in from Google and from this computer. Returns whether
/// Google confirmed (`false`: it couldn't be told, so the user should remove
/// the access at [`CONNECTIONS_URL`]). The local copy is gone either way.
pub fn forget(secrets: &dyn SecretStore, http: &dyn Http) -> Result<bool> {
    let confirmed = match secrets.get(SecretName::GmailRefreshToken)? {
        None => true,
        Some(token) => revoke(http, &token),
    };
    for name in SecretName::ALL {
        secrets.delete(name)?;
    }
    Ok(confirmed)
}

/// `auth revoke`: [`forget`] the sign-in and record it. What was found
/// stays, so the access can be removed right after a scan.
pub fn disconnect(store: &Store, secrets: &dyn SecretStore, http: &dyn Http) -> Result<bool> {
    let confirmed = forget(secrets, http)?;
    let was_connected = connection(store)? != Connection::None;
    store.set_meta_value(CONNECTED_AT, None)?;
    store.set_meta_value(ENDED, None)?;
    if was_connected {
        store.log(&[NewEntry::event(Event::GmailDisconnected)])?;
    }
    Ok(confirmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "123-example.apps.googleusercontent.com";

    #[test]
    fn client_files_are_read_and_errors_never_show_them() {
        let file = format!(
            r#"{{"installed":{{"client_id":"{ID}","client_secret":"not-a-real-token","auth_uri":"https://evil.example/"}}}}"#
        );
        let c = OAuthClient::from_file(file.as_bytes()).expect("reads");
        assert_eq!(c.id, ID);
        let back = OAuthClient::from_secret(&c.to_secret()).expect("round trip");
        assert_eq!(
            back.secret.expect("secret").expose_secret(),
            "not-a-real-token"
        );
        for bad in [
            r#"{"web":{"client_id":"x","client_secret":"not-a-real-token"}}"#,
            r#"{"installed":{"client_id":"not-a-real-token"}}"#,
            r#"{"installed":"not-a-real-token"}"#,
            "not-a-real-token",
            "{}",
        ] {
            let e = OAuthClient::from_file(bad.as_bytes()).err().expect(bad);
            assert_eq!(e.code(), ErrorCode::Usage);
            assert!(!e.to_string().contains("not-a-real"), "{e}");
        }
    }

    #[test]
    fn only_googles_answer_to_this_sign_in_counts() {
        let state = CsrfToken::new("right".into());
        assert!(matches!(
            parse_callback("/?state=right&code=4%2Fabc", &state),
            Some(Callback::Code(c)) if c.secret() == "4/abc"
        ));
        assert!(matches!(
            parse_callback("/?error=access_denied&state=right", &state),
            Some(Callback::Refused(w)) if w == "access_denied"
        ));
        for ignored in [
            "/?state=wrong&code=x",
            "/?code=x",
            "/favicon.ico",
            "/other?state=right&code=x",
            "/?state=right",
        ] {
            assert!(parse_callback(ignored, &state).is_none(), "{ignored}");
        }
    }

    #[test]
    fn the_wait_can_be_cancelled_and_ends() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("binds");
        let state = CsrfToken::new("s".into());
        for (timeout, cancel) in [(Duration::ZERO, false), (SIGN_IN_TIMEOUT, true)] {
            let e = wait_for_callback(&listener, &state, timeout, &|| cancel).expect_err("ends");
            assert_eq!(e.code(), ErrorCode::SignInRequired);
        }
    }
}
