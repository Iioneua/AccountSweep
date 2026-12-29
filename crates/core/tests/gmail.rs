//! The tool's own Gmail connection against a stand-in for Google: sign-in,
//! scan, and how both fit the sweep. No network, no real keychain, no real
//! data.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use accountsweep_core::flow::{self, Phase, Step};
use accountsweep_core::gmail_auth::{self, Connection, OAuthClient, SCOPE};
use accountsweep_core::gmail_scan::{self, Extent, ScanReport};
use accountsweep_core::ingest::{self, Kind};
use accountsweep_core::net::{Http, Request, Response, check_request};
use accountsweep_core::news::Clock;
use accountsweep_core::output::{AGENT_OUTPUT_LIMIT, ErrorCode};
use accountsweep_core::report;
use accountsweep_core::schemas;
use accountsweep_core::secrets::{SecretName, SecretStore};
use accountsweep_core::store::Store;
use accountsweep_core::{Error, Result};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use time::macros::datetime;
use time::{Date, Duration, OffsetDateTime};

const CLIENT_ID: &str = "123-example.apps.googleusercontent.com";
const REFRESH: &str = "not-a-real-token-refresh";
const ACCESS: &str = "not-a-real-token-access";
const ADDRESS: &str = "me@mailbox.example";
const NOW: OffsetDateTime = datetime!(2026-06-01 12:00 UTC);

struct TempHome(PathBuf);

impl TempHome {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        TempHome(std::env::temp_dir().join(format!(
            "accountsweep-gmail-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        )))
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Memory {
    held: RefCell<BTreeMap<SecretName, String>>,
    locked: Cell<bool>,
}

impl SecretStore for Memory {
    fn get(&self, name: SecretName) -> Result<Option<SecretString>> {
        Ok(self
            .held
            .borrow()
            .get(&name)
            .map(|v| SecretString::from(v.as_str())))
    }
    fn set(&self, name: SecretName, value: &SecretString) -> Result<()> {
        if self.locked.get() {
            return Err(Error::coded(ErrorCode::Keychain, "locked"));
        }
        self.held
            .borrow_mut()
            .insert(name, value.expose_secret().into());
        Ok(())
    }
    fn delete(&self, name: SecretName) -> Result<()> {
        self.held.borrow_mut().remove(&name);
        Ok(())
    }
}

struct FakeClock(Cell<OffsetDateTime>);

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        self.0.get()
    }
    fn sleep(&self, d: Duration) {
        assert!(!d.is_negative());
        self.0.set(self.0.get() + d);
    }
}

/// One message in the fake mailbox.
struct Mail {
    id: String,
    from: &'static str,
    subject: &'static str,
    labels: &'static [&'static str],
}

/// A Gmail id of a message received at `at` (its upper bits are the time).
fn id_at(at: OffsetDateTime, n: u64) -> String {
    let ms = u64::try_from(at.unix_timestamp()).expect("after 1970") * 1000;
    format!("{:016x}", (ms << 20) | n)
}

fn mail(days_ago: i64, n: u64, from: &'static str, subject: &'static str) -> Mail {
    Mail {
        id: id_at(NOW - Duration::days(days_ago), n),
        from,
        subject,
        labels: &["INBOX"],
    }
}

/// A stand-in for Google's token and Gmail addresses. It refuses what the
/// real network layer would.
struct Google {
    /// Newest first.
    mail: RefCell<Vec<Mail>>,
    /// Ids that Gmail's history lists as new; `None`: the history is gone.
    history: RefCell<Option<Vec<String>>>,
    /// The scope granted.
    scope: RefCell<String>,
    /// Google ended the sign-in.
    ended: Cell<bool>,
    /// Can't be reached.
    offline: Cell<bool>,
    /// Answers to give to the next message reads, instead of the message.
    trouble: RefCell<Vec<(u16, Option<u64>, &'static str)>>,
    /// Every request: address, and the form sent.
    seen: RefCell<Vec<(String, String)>>,
}

impl Google {
    fn new(mail: Vec<Mail>) -> Self {
        Google {
            mail: RefCell::new(mail),
            history: RefCell::new(None),
            scope: RefCell::new(SCOPE.into()),
            ended: Cell::new(false),
            offline: Cell::new(false),
            trouble: RefCell::default(),
            seen: RefCell::default(),
        }
    }

    fn requests(&self, part: &str) -> Vec<(String, String)> {
        self.seen
            .borrow()
            .iter()
            .filter(|(u, _)| u.contains(part))
            .cloned()
            .collect()
    }

    fn answer(&self, url: &str, form: &str) -> (u16, Option<u64>, Value) {
        let ok = |v| (200, None, v);
        if url.ends_with("/token") {
            if self.ended.get() {
                return (400, None, json!({"error": "invalid_grant"}));
            }
            let mut v = json!({
                "access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer",
                "scope": *self.scope.borrow(),
            });
            if form.contains("grant_type=authorization_code") {
                v["refresh_token"] = json!(REFRESH);
            }
            return ok(v);
        }
        if url.ends_with("/revoke") {
            return ok(json!({}));
        }
        let path = url
            .strip_prefix("https://gmail.googleapis.com/gmail/v1/users/me/")
            .expect("a Gmail address");
        let mail = self.mail.borrow();
        if path.starts_with("profile") {
            return ok(
                json!({"emailAddress": ADDRESS, "messagesTotal": mail.len(), "historyId": "900"}),
            );
        }
        if path.starts_with("history?startHistoryId=900&") {
            return match &*self.history.borrow() {
                None => (404, None, json!({})),
                Some(ids) => ok(json!({"history": [{"messagesAdded":
                    ids.iter().map(|id| json!({"message": {"id": id}})).collect::<Vec<_>>()}]})),
            };
        }
        if path.starts_with("messages?") {
            // Pages of 100, so that several are needed.
            let from: usize = path
                .split_once("pageToken=p")
                .map_or(0, |(_, n)| n.parse().expect("page"));
            let ids: Vec<Value> = mail
                .iter()
                .skip(from)
                .take(100)
                .map(|m| json!({"id": m.id}))
                .collect();
            let mut v = json!({"messages": ids});
            if from + 100 < mail.len() {
                v["nextPageToken"] = json!(format!("p{}", from + 100));
            }
            return ok(v);
        }
        if let Some((status, retry, body)) = self.trouble.borrow_mut().pop() {
            return (
                status,
                retry,
                serde_json::from_str(body).unwrap_or(Value::Null),
            );
        }
        let id = path
            .strip_prefix("messages/")
            .and_then(|p| p.split_once('?'))
            .map(|(id, _)| id)
            .expect("a message");
        let Some(m) = mail.iter().find(|m| m.id == id) else {
            return (404, None, json!({}));
        };
        ok(json!({"labelIds": m.labels, "payload": {"headers": [
            {"name": "From", "value": m.from}, {"name": "Subject", "value": m.subject}]}}))
    }
}

impl Http for Google {
    fn send(&self, request: &Request<'_>) -> Result<Response> {
        check_request(request)?;
        if self.offline.get() {
            return Err(Error::coded(ErrorCode::Network, "offline"));
        }
        let (url, form) = match request {
            Request::Form { url, body } => (*url, String::from_utf8_lossy(body).into_owned()),
            Request::Read { url, token } => {
                assert_eq!(token.expose_secret(), ACCESS);
                (*url, String::new())
            }
        };
        self.seen.borrow_mut().push((url.into(), form.clone()));
        let (status, retry_after, body) = self.answer(url, &form);
        Ok(Response {
            status,
            retry_after,
            body: body.to_string().into_bytes().into(),
        })
    }
}

struct World {
    home: TempHome,
    store: Store,
    secrets: Memory,
    google: Google,
    clock: FakeClock,
}

/// The value of `key` in a URL's query, decoded enough for these tests.
fn param(url: &str, key: &str) -> String {
    let query = url.split_once('?').expect("query").1;
    query
        .split('&')
        .find_map(|p| p.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key} in {url}"))
        .replace("%3A", ":")
        .replace("%2F", "/")
}

/// Play the browser: call the loopback address back; returns the page shown.
fn call_back(redirect: &str, query: String) -> std::thread::JoinHandle<String> {
    let host = redirect
        .strip_prefix("http://")
        .expect("http")
        .trim_end_matches('/')
        .to_string();
    assert!(host.starts_with("127.0.0.1:"), "{host}");
    std::thread::spawn(move || {
        let mut s = TcpStream::connect(&host).expect("connects");
        write!(s, "GET /?{query} HTTP/1.1\r\nHost: {host}\r\n\r\n").expect("sends");
        let mut page = String::new();
        s.read_to_string(&mut page).expect("reads");
        page
    })
}

impl World {
    fn new(mail: Vec<Mail>) -> Self {
        let home = TempHome::new();
        let store = Store::open(&home.0).expect("opens");
        World {
            home,
            store,
            secrets: Memory::default(),
            google: Google::new(mail),
            clock: FakeClock(Cell::new(NOW)),
        }
    }

    fn connected(mail: Vec<Mail>) -> Self {
        let w = World::new(mail);
        w.sign_in("code=4%2Fnot-a-real-code").0.expect("signs in");
        w
    }

    /// Sign in; the browser brings back `answer` and the right state.
    fn sign_in(&self, answer: &str) -> (Result<()>, String, String) {
        let client = OAuthClient::new(CLIENT_ID, Some("not-a-real-password".into())).expect("id");
        let mut browser = None;
        let mut opened = String::new();
        let result = gmail_auth::sign_in(
            &self.store,
            &self.secrets,
            &self.google,
            &client,
            &mut |url| {
                opened = url.into();
                let query = format!("state={}&{answer}", param(url, "state"));
                browser = Some(call_back(&param(url, "redirect_uri"), query));
                Ok(())
            },
            &|| false,
        );
        let page = browser.expect("opened").join().expect("answered");
        (result, opened, page)
    }

    fn scan(&self, extent: Extent) -> Result<ScanReport> {
        gmail_scan::scan(
            &self.store,
            &self.secrets,
            &self.google,
            &self.clock,
            extent,
            &mut |_| true,
        )
    }

    fn sites(&self) -> Vec<String> {
        let mut sites: Vec<String> = self
            .store
            .accounts()
            .expect("accounts")
            .into_iter()
            .filter_map(|a| a.domain)
            .collect();
        sites.sort();
        sites
    }

    fn next(&self) -> flow::Instruction {
        let i = flow::next_at(&self.store, NOW).expect("next");
        let doc: Value =
            serde_json::from_str(schemas::get("next.v1").expect("schema").json).expect("JSON");
        let value = serde_json::to_value(&i).expect("serializes");
        assert!(
            jsonschema::draft202012::is_valid(&doc, &value),
            "invalid next.v1: {value}"
        );
        assert!(value.to_string().len() < AGENT_OUTPUT_LIMIT);
        i
    }
}

fn inbox() -> Vec<Mail> {
    vec![
        mail(
            1,
            1,
            "Shop <orders@shop.example>",
            "Your order 4711 is confirmed",
        ),
        mail(2, 2, "Alex <alex@friend.example>", "Dinner on Friday?"),
        mail(40, 3, "News <hello@paper.example>", "Welcome to The Paper"),
        mail(
            400,
            4,
            "Bank <no-reply@bank.example>",
            "Reset your password",
        ),
    ]
}

/// `n` messages from different sites, newest first.
fn many(n: u64) -> Vec<Mail> {
    (0..n)
        .map(|i| {
            mail(
                i64::try_from(i / 10).expect("small"),
                n - i,
                "Shop <orders@shop.example>",
                "Your order is confirmed",
            )
        })
        .collect()
}

#[test]
fn signing_in_asks_only_for_headers_and_keeps_the_token_in_the_keychain() {
    let w = World::new(Vec::new());
    let (result, url, page) = w.sign_in("code=4%2Fnot-a-real-code");
    result.expect("signs in");
    assert!(url.starts_with("https://accounts.google.com/"), "{url}");
    assert_eq!(param(&url, "scope"), SCOPE);
    assert_eq!(param(&url, "code_challenge_method"), "S256");
    assert_eq!(param(&url, "client_id"), CLIENT_ID);
    assert!(!url.contains("not-a-real"), "{url}");
    assert!(page.contains("You're signed in"), "{page}");
    assert!(!page.contains("not-a-real"), "{page}");

    let exchange = &w.google.requests("/token")[0].1;
    assert!(exchange.contains("code_verifier="), "{exchange}");
    assert_eq!(
        w.secrets.held.borrow()[&SecretName::GmailRefreshToken],
        REFRESH
    );
    assert_eq!(
        gmail_auth::connection(&w.store).expect("reads"),
        Connection::Connected
    );
    assert_eq!(
        gmail_scan::mailbox_address(&w.store, &w.secrets, &w.google, &w.clock).expect("asks"),
        ADDRESS
    );
}

#[test]
fn a_sign_in_that_fails_connects_nothing() {
    let w = World::new(Vec::new());
    let (refused, _, page) = w.sign_in("error=access_denied");
    assert_eq!(
        refused.expect_err("refused").code(),
        ErrorCode::SignInRequired
    );
    assert!(page.contains("didn't work"), "{page}");

    // Signed in, but the box for the permission was left unticked.
    w.google.scope.replace("openid".into());
    let e = w.sign_in("code=x").0.expect_err("no permission");
    assert!(e.to_string().contains("tick that box"), "{e}");
    w.google.scope.replace(SCOPE.into());

    // The keychain is locked: the new access isn't left behind at Google.
    w.secrets.locked.set(true);
    let e = w.sign_in("code=x").0.expect_err("locked");
    assert_eq!(e.code(), ErrorCode::Keychain);
    assert_eq!(w.google.requests("/revoke").len(), 1);

    assert!(w.secrets.held.borrow().is_empty());
    assert_eq!(
        gmail_auth::connection(&w.store).expect("reads"),
        Connection::None
    );
    let e = w.scan(Extent::default()).expect_err("not connected");
    assert_eq!(e.code(), ErrorCode::SignInRequired);
}

#[test]
fn a_scan_finds_accounts_and_stores_no_email() {
    let w = World::connected(inbox());
    let r = w.scan(Extent::default()).expect("scans");
    assert!(r.done);
    assert_eq!((r.read, r.stored, r.ignored), (4, 3, 1));
    assert_eq!(w.sites(), ["bank.example", "paper.example", "shop.example"]);

    // Only headers were asked for, and never the preview.
    for (url, _) in w.google.requests("/messages/") {
        assert!(
            url.contains("format=metadata") && url.contains("fields="),
            "{url}"
        );
        assert!(!url.contains("snippet"), "{url}");
    }

    let mut stored = Vec::new();
    for f in fs::read_dir(&w.home.0).expect("lists") {
        stored.extend(fs::read(f.expect("entry").path()).expect("reads"));
    }
    let mut out = serde_json::to_string(&r).expect("serializes");
    out.push_str(&String::from_utf8_lossy(&stored));
    let ids: Vec<String> = inbox().into_iter().map(|m| m.id).collect();
    for secret in [
        "4711",
        "Dinner",
        "friend.example",
        "orders@",
        ADDRESS,
        "not-a-real",
    ]
    .into_iter()
    .chain(ids.iter().map(String::as_str))
    {
        assert!(!out.contains(secret), "stored or shown: {secret}");
    }
}

#[test]
fn a_guided_scan_stops_in_time_and_goes_on_where_it_was() {
    let w = World::connected(many(1000));
    let start = w.clock.now();
    let first = w.scan(Extent::sweep()).expect("scans");
    assert!(!first.done);
    assert!(first.read > 300, "{first:?}");
    let took = w.clock.now() - start;
    assert!(took < Duration::seconds(95), "{took}");
    assert!(!gmail_scan::finished(&w.store).expect("reads"));

    let mut read = first.read;
    for _ in 0..5 {
        let r = w.scan(Extent::sweep()).expect("scans");
        read += r.read;
        if r.done {
            break;
        }
    }
    assert!(gmail_scan::finished(&w.store).expect("reads"));
    // No message was read twice.
    assert_eq!(read, 1000);
    assert_eq!(w.google.requests("/messages/").len(), 1000);
}

#[test]
fn the_caller_can_stop_a_scan_without_losing_what_was_read() {
    let w = World::connected(many(200));
    let r = gmail_scan::scan(
        &w.store,
        &w.secrets,
        &w.google,
        &w.clock,
        Extent::default(),
        &mut |r| r.read < 100,
    )
    .expect("scans");
    assert_eq!((r.done, r.read, r.read_total), (false, 100, 100));
    let r = w.scan(Extent::default()).expect("scans");
    assert_eq!((r.done, r.read, r.read_total), (true, 100, 200));
}

#[test]
fn a_scan_can_be_limited_by_day_or_number() {
    let w = World::connected(inbox());
    let since: Date = (NOW - Duration::days(50)).date();
    let r = w
        .scan(Extent {
            since: Some(since),
            ..Extent::default()
        })
        .expect("scans");
    assert_eq!((r.done, r.read), (true, 3));

    let w = World::connected(inbox());
    let r = w
        .scan(Extent {
            newest: Some(1),
            ..Extent::default()
        })
        .expect("scans");
    assert_eq!((r.done, r.read), (true, 1));
    // The rest is still read when everything is asked for.
    assert_eq!(w.scan(Extent::default()).expect("scans").read, 3);
}

#[test]
fn later_scans_read_only_new_mail() {
    let w = World::connected(inbox());
    w.scan(Extent::default()).expect("scans");
    let new = mail(0, 9, "Club <hi@club.example>", "Welcome to the club");
    w.google.history.replace(Some(vec![new.id.clone()]));
    w.google.mail.borrow_mut().insert(0, new);
    let lists = w.google.requests("/messages?").len();
    assert_eq!(w.scan(Extent::default()).expect("scans").read, 1);
    assert_eq!(w.google.requests("/messages?").len(), lists);

    // Gmail no longer has the history: list again, read only what's new.
    w.google.history.replace(None);
    let new = mail(0, 10, "Gym <hi@gym.example>", "Welcome to the gym");
    w.google.mail.borrow_mut().insert(0, new);
    assert_eq!(w.scan(Extent::default()).expect("scans").read, 1);
    assert!(w.sites().contains(&"gym.example".to_string()));
}

#[test]
fn a_scan_waits_when_google_asks_and_renews_its_access() {
    let limit = r#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#;
    let w = World::connected(inbox());
    // Taken from the end: slow down twice, then the access ran out.
    w.google.trouble.replace(vec![
        (401, None, "{}"),
        (403, None, limit),
        (429, Some(7), "{}"),
    ]);
    let tokens = w.google.requests("/token").len();
    let r = w.scan(Extent::default()).expect("scans");
    assert_eq!((r.done, r.read), (true, 4));
    assert!(w.clock.now() - NOW >= Duration::seconds(7 + 4));
    assert_eq!(w.google.requests("/token").len(), tokens + 2);

    // It never stops slowing down: what was read is kept, and it says so.
    let w = World::connected(many(60));
    w.scan(Extent {
        newest: Some(50),
        ..Extent::default()
    })
    .expect("scans");
    w.google.trouble.replace(vec![(429, Some(3600), "{}"); 20]);
    let start = w.clock.now();
    let e = w.scan(Extent::sweep()).expect_err("gives up");
    assert_eq!(e.code(), ErrorCode::Network);
    assert!(w.clock.now() - start <= Duration::seconds(90));
}

#[test]
fn the_sweep_uses_the_connection_and_asks_for_less() {
    let w = World::connected(inbox());
    // The user had refused Basic: that doesn't answer this question.
    flow::answer(&w.store, "consent", "no").expect("answers");
    let i = w.next();
    let Step::AskUser { key, say, .. } = &i.step else {
        panic!("{i:?}")
    };
    assert_eq!(*key, "consent_list");
    assert!(say.contains("don't see your emails"), "{say}");
    flow::answer(&w.store, "consent_list", "yes").expect("answers");
    let i = w.next();
    let Step::AskUser { key, options, .. } = &i.step else {
        panic!("{i:?}")
    };
    assert_eq!(*key, "sources");
    assert!(options[0].label.contains("itself"));
    flow::answer(&w.store, "sources", "gmail").expect("answers");

    // This consent doesn't let an agent send email headers.
    let e = ingest::ingest(&w.store, Kind::GmailHeaders, "{}").expect_err("refused");
    assert_eq!(e.code(), ErrorCode::ConsentRequired);

    let run = |i: &flow::Instruction| match &i.step {
        Step::Run { command, .. } => command.join(" "),
        other => panic!("{other:?}"),
    };
    assert_eq!(run(&w.next()), "accountsweep scan gmail --agent");

    // Google ended the sign-in: only the user can renew it.
    w.google.ended.set(true);
    let e = w.scan(Extent::sweep()).expect_err("ended");
    assert_eq!(e.code(), ErrorCode::SignInRequired);
    let i = w.next();
    assert_eq!(i.phase, Phase::Discover);
    assert!(
        matches!(&i.step, Step::HumanStep { say } if say.contains("accountsweep auth gmail")),
        "{i:?}"
    );
    w.google.ended.set(false);
    w.sign_in("code=x").0.expect("signs in again");

    assert!(w.scan(Extent::sweep()).expect("scans").done);
    assert_eq!(run(&w.next()), "accountsweep breaches --agent");
    let built = report::build(&w.store, NOW).expect("builds");
    assert_eq!(built.checks.gmail, report::CheckStatus::Done);

    // Removing the access after the scan doesn't bring Basic back.
    assert!(gmail_auth::disconnect(&w.store, &w.secrets, &w.google).expect("disconnects"));
    assert_eq!(run(&w.next()), "accountsweep breaches --agent");
    let log = w.store.audit_entries().expect("log");
    for e in ["gmail_connected", "gmail_disconnected"] {
        assert!(log.iter().any(|l| l.event == e), "{e}");
    }

    assert!(flow::withdraw_consent(&w.store).expect("withdraws"));
    assert!(matches!(
        w.next().step,
        Step::AskUser {
            key: "consent_list",
            ..
        }
    ));
}

#[test]
fn without_a_connection_the_sweep_is_basic() {
    let w = World::new(Vec::new());
    assert!(matches!(
        w.next().step,
        Step::AskUser { key: "consent", .. }
    ));
    let e = flow::answer(&w.store, "consent_list", "yes").expect_err("not asked");
    assert_eq!(e.code(), ErrorCode::InvalidAnswer);
    flow::answer(&w.store, "consent", "yes").expect("answers");
    flow::answer(&w.store, "sources", "gmail").expect("answers");
    assert!(matches!(w.next().step, Step::ConnectorRead { .. }));
}

#[test]
fn removing_the_connection_says_whether_google_knows() {
    let w = World::connected(inbox());
    w.google.offline.set(true);
    assert!(!gmail_auth::disconnect(&w.store, &w.secrets, &w.google).expect("disconnects"));
    assert!(w.secrets.held.borrow().is_empty());

    let w = World::connected(inbox());
    assert!(gmail_auth::disconnect(&w.store, &w.secrets, &w.google).expect("disconnects"));
    let sent = w.google.requests("/revoke");
    assert_eq!(sent[0].1, format!("token={REFRESH}"));
}
