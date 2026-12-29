//! The tool's own Gmail scan (Advanced): reads the inbox's headers directly,
//! so no email passes through an AI model.
//!
//! With the `gmail.metadata` permission Gmail offers no search, so the scan
//! lists messages newest first and reads each one's sender, subject and
//! labels. They are sorted in memory by the same rules as in Basic and then
//! dropped; what is stored is the same too, plus a hash of each message id,
//! so a scan can stop at any time and go on later.
//!
//! Google allows about 300 messages a minute per user (6,000 quota units,
//! 20 per message), whether or not requests are batched, so they are sent
//! one after the other at that pace.
//!
//! Like `gmail_auth`, this works without the command line or an AI agent:
//! the caller gets progress after each batch and can stop the scan.

use std::collections::BTreeSet;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use time::{Date, Duration, OffsetDateTime};

use crate::classify::{date_from_gmail_id, parse_from};
use crate::error::{Error, Result};
use crate::gmail_auth;
use crate::ingest::{Message, Sorted, message_hash, sort_message};
use crate::net::{Http, Request};
use crate::news::Clock;
use crate::output::ErrorCode;
use crate::rules::Category;
use crate::secrets::SecretStore;
use crate::store::{NewSighting, Store};

const API: &str = "https://gmail.googleapis.com/gmail/v1/users/me";

/// How many of the newest messages a guided sweep reads (about 10 minutes).
/// The user can scan everything with `accountsweep scan gmail`.
pub const SWEEP_MESSAGES: u32 = 3000;

/// How long one run in a guided sweep may take: agents stop commands that
/// run for two minutes.
pub const SWEEP_RUN_TIME: Duration = Duration::seconds(90);

/// Shortest time between two message reads: 6,000 units a minute at 20 each,
/// with a little room for the listing.
const MIN_GAP: Duration = Duration::milliseconds(205);
/// Messages stored at once; what a stopped scan can lose.
const BATCH: usize = 50;
/// Tries per request when Google says to slow down or is unavailable.
const TRIES: u32 = 5;
/// Longest single wait before trying again.
const MAX_WAIT: Duration = Duration::seconds(60);
/// More pages than this (500 messages each) isn't a mailbox but an error.
const MAX_PAGES: usize = 20_000;

/// `meta` key: how far the last finished scan went (`all`, or something
/// narrower). Set: the sweep needn't scan again.
const COVERED: &str = "gmail_scan_covered";
/// `meta` key: Gmail's change counter at the last complete scan.
const HISTORY_ID: &str = "gmail_scan_history_id";

const ALL: &str = "all";

/// Labels of mail that isn't an incoming message.
const NOT_INCOMING: [&str; 5] = ["SENT", "DRAFT", "CHAT", "SPAM", "TRASH"];

/// How much to scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extent {
    /// Only messages of this day or later.
    pub since: Option<Date>,
    /// Only the newest this many messages.
    pub newest: Option<u32>,
    /// Stop after this long; the next run goes on.
    pub time_limit: Option<Duration>,
}

impl Extent {
    /// One run of a guided sweep.
    pub fn sweep() -> Self {
        Extent {
            since: None,
            newest: Some(SWEEP_MESSAGES),
            time_limit: Some(SWEEP_RUN_TIME),
        }
    }
}

/// What a scan did so far.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScanReport {
    /// Whether everything asked for has been read. If not, run it again.
    pub done: bool,
    /// Messages read in this run.
    pub read: u32,
    /// Of those, messages that say something about an account.
    pub stored: u32,
    /// Of those, messages from people and the user's own, ignored.
    pub ignored: u32,
    /// Messages read in all runs.
    pub read_total: u32,
    /// Messages in the mailbox (sent ones too), as Gmail counts them.
    pub mailbox_total: u32,
    /// Items now known in total.
    pub items_total: u32,
    /// Problems that didn't lose anything.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Whether a scan has finished since the user last signed in.
pub fn finished(store: &Store) -> Result<bool> {
    Ok(store.meta_value(COVERED)?.is_some())
}

/// Forget how far the scan got (after a new sign-in, maybe to another
/// mailbox). Messages already read aren't read again.
pub(crate) fn forget_position(store: &Store) -> Result<()> {
    store.set_meta_value(COVERED, None)?;
    store.set_meta_value(HISTORY_ID, None)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    email_address: String,
    #[serde(default)]
    messages_total: u32,
    history_id: String,
}

#[derive(Deserialize)]
struct Listed {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListPage {
    #[serde(default)]
    messages: Vec<Listed>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryPage {
    #[serde(default)]
    history: Vec<Change>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Change {
    #[serde(default)]
    messages_added: Vec<Added>,
}

#[derive(Deserialize)]
struct Added {
    message: Listed,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    #[serde(default)]
    label_ids: Vec<String>,
    internal_date: Option<String>,
    payload: Option<Payload>,
}

#[derive(Deserialize)]
struct Payload {
    #[serde(default)]
    headers: Vec<HeaderField>,
}

#[derive(Deserialize)]
struct HeaderField {
    name: String,
    value: String,
}

impl Metadata {
    fn header(&self, name: &str) -> Option<&str> {
        self.payload
            .as_ref()?
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    fn has(&self, label: &str) -> bool {
        self.label_ids.iter().any(|l| l == label)
    }

    /// The day Gmail received it.
    fn day(&self) -> Option<Date> {
        let ms: i64 = self.internal_date.as_deref()?.parse().ok()?;
        Some(OffsetDateTime::from_unix_timestamp(ms / 1000).ok()?.date())
    }
}

/// An id or token from Gmail that is safe to put in a URL.
fn is_plain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn unreadable() -> Error {
    Error::coded(ErrorCode::Network, "Gmail's answer could not be read")
}

/// The machine-readable reasons in a Google error (its text is dropped).
fn reasons(body: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return out;
    };
    for list in ["errors", "details"] {
        for e in v["error"][list].as_array().into_iter().flatten() {
            if let Some(r) = e["reason"].as_str() {
                out.insert(r.to_string());
            }
        }
    }
    out
}

fn is_rate_limit(status: u16, reasons: &BTreeSet<String>) -> bool {
    status == 429
        || (status == 403
            && [
                "rateLimitExceeded",
                "userRateLimitExceeded",
                "RATE_LIMIT_EXCEEDED",
            ]
            .iter()
            .any(|r| reasons.contains(*r)))
}

/// A connection to the Gmail API for one run.
struct Api<'a> {
    store: &'a Store,
    secrets: &'a dyn SecretStore,
    http: &'a dyn Http,
    clock: &'a dyn Clock,
    token: SecretString,
    last_read: Option<OffsetDateTime>,
    /// Never wait past this.
    deadline: Option<OffsetDateTime>,
}

impl<'a> Api<'a> {
    fn connect(
        store: &'a Store,
        secrets: &'a dyn SecretStore,
        http: &'a dyn Http,
        clock: &'a dyn Clock,
    ) -> Result<Self> {
        Ok(Api {
            store,
            secrets,
            http,
            clock,
            token: gmail_auth::access_token(store, secrets, http)?,
            last_read: None,
            deadline: None,
        })
    }

    /// GET `url` as JSON; `None` for 404. Waits and tries again when Google
    /// asks to slow down, and renews the access token once when it ran out
    /// (they last an hour).
    fn get<T: serde::de::DeserializeOwned>(&mut self, url: &str) -> Result<Option<T>> {
        let mut renewed = false;
        let mut tries = 0;
        loop {
            let answer = self.http.send(&Request::Read {
                url,
                token: &self.token,
            })?;
            let status = answer.status;
            if (200..300).contains(&status) {
                return serde_json::from_slice(&answer.body)
                    .map(Some)
                    .map_err(|_| unreadable());
            }
            if status == 404 {
                return Ok(None);
            }
            if status == 401 && !renewed {
                self.token = gmail_auth::access_token(self.store, self.secrets, self.http)?;
                renewed = true;
                continue;
            }
            let reasons = reasons(&answer.body);
            if is_rate_limit(status, &reasons) || status >= 500 {
                tries += 1;
                let wait = answer
                    .retry_after
                    .and_then(|s| i64::try_from(s).ok())
                    .map_or(Duration::seconds(1 << tries), Duration::seconds)
                    .min(MAX_WAIT);
                let in_time = self.deadline.is_none_or(|d| self.clock.now() + wait <= d);
                if tries < TRIES && in_time {
                    self.clock.sleep(wait);
                    continue;
                }
                return Err(Error::coded(
                    ErrorCode::Network,
                    format!(
                        "Gmail is asking to slow down or is unavailable (it answered {status}); try again in a few minutes"
                    ),
                ));
            }
            if ["accessNotConfigured", "SERVICE_DISABLED"]
                .iter()
                .any(|r| reasons.contains(*r))
            {
                return Err(Error::coded(
                    ErrorCode::Network,
                    "the Gmail API isn't turned on in your Google Cloud project; turn it on there, wait a few minutes and try again",
                ));
            }
            return Err(match status {
                401 | 403 => {
                    gmail_auth::mark_ended(self.store)?;
                    Error::coded(
                        ErrorCode::SignInRequired,
                        "Gmail refused the access; sign in again with `accountsweep auth gmail`",
                    )
                }
                _ => Error::coded(
                    ErrorCode::Network,
                    format!("Gmail answered with an error ({status})"),
                ),
            });
        }
    }

    fn profile(&mut self) -> Result<Profile> {
        self.get(&format!(
            "{API}/profile?fields=emailAddress,messagesTotal,historyId"
        ))?
        .ok_or_else(unreadable)
    }

    /// One message's labels, date and three headers (`None`: deleted since).
    /// `fields` leaves out the rest, such as the text preview.
    fn message(&mut self, id: &str) -> Result<Option<Metadata>> {
        let now = self.clock.now();
        if let Some(last) = self.last_read {
            let wait = (last + MIN_GAP - now).min(MIN_GAP);
            if wait.is_positive() {
                self.clock.sleep(wait);
            }
        }
        self.last_read = Some(self.clock.now());
        self.get(&format!(
            "{API}/messages/{id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=List-Unsubscribe&fields=labelIds,internalDate,payload/headers"
        ))
    }
}

/// The address of the connected mailbox, to show the user which one it is.
/// Not stored.
pub fn mailbox_address(
    store: &Store,
    secrets: &dyn SecretStore,
    http: &dyn Http,
    clock: &dyn Clock,
) -> Result<String> {
    Ok(Api::connect(store, secrets, http, clock)?
        .profile()?
        .email_address)
}

/// Mailbox names that machines send from.
const AUTOMATED: [&str; 9] = [
    "no-reply",
    "noreply",
    "no_reply",
    "donotreply",
    "do-not-reply",
    "notification",
    "notifications",
    "notify",
    "mailer",
];

/// What a message is when its subject says nothing: Gmail's own tab first
/// (as in Basic, D83), then signs of bulk or automated mail. `None`: it may
/// be from a person.
fn category_without_subject(m: &Metadata, from: &str) -> Option<Category> {
    if m.has("CATEGORY_UPDATES") || m.has("CATEGORY_SOCIAL") {
        return Some(Category::Notification);
    }
    if m.has("CATEGORY_PROMOTIONS")
        || m.has("CATEGORY_FORUMS")
        || m.header("List-Unsubscribe").is_some()
    {
        return Some(Category::Newsletter);
    }
    let local = parse_from(from)?.local;
    AUTOMATED
        .iter()
        .any(|a| {
            local
                .strip_prefix(a)
                .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphabetic()))
        })
        .then_some(Category::Notification)
}

/// Whether the subject marks a reply or a forwarded mail.
fn is_conversation(subject: &str) -> bool {
    let s = subject.trim_start().to_ascii_lowercase();
    ["re:", "fw:", "fwd:"].iter().any(|p| s.starts_with(p))
}

/// What to store about a message; `None`: nothing.
fn sort(id: &str, m: &Metadata, today: Date) -> Option<NewSighting> {
    if NOT_INCOMING.iter().any(|l| m.has(l)) {
        return None;
    }
    let from = m.header("From")?;
    let subject = m.header("Subject");
    let fallback = category_without_subject(m, from);
    if fallback.is_none() && subject.is_some_and(is_conversation) {
        return None;
    }
    let message = Message {
        id,
        from,
        subject,
        seen_on: m.day(),
    };
    match sort_message(&message, fallback, today) {
        Sorted::Site(s) => Some(*s),
        Sorted::Personal | Sorted::Unparsed | Sorted::NoSubject => None,
    }
}

/// The ids to read, page by page.
enum Source {
    /// Every message, newest first.
    List,
    /// Those that came after this point of Gmail's history.
    Changes(String),
}

/// Scan the mailbox as far as `extent` says. `progress` gets the state
/// after each batch and returns whether to go on.
///
/// A run that stops early (time limit, `progress`, or Google asking to slow
/// down after some messages were read) isn't an error: `done` is `false`,
/// and the next run goes on from there.
pub fn scan(
    store: &Store,
    secrets: &dyn SecretStore,
    http: &dyn Http,
    clock: &dyn Clock,
    extent: Extent,
    progress: &mut dyn FnMut(&ScanReport) -> bool,
) -> Result<ScanReport> {
    let start = clock.now();
    let mut api = Api::connect(store, secrets, http, clock)?;
    api.deadline = extent.time_limit.map(|l| start + l);
    let profile = api.profile()?;
    let complete = store.meta_value(COVERED)?.as_deref() == Some(ALL);
    let source = match store.meta_value(HISTORY_ID)? {
        Some(h) if complete && is_plain(&h) => Source::Changes(h),
        _ => Source::List,
    };
    let mut run = Run {
        api,
        start,
        extent,
        progress,
        pending: Pending::default(),
        report: ScanReport {
            items_total: store.summary()?.total,
            read_total: store.scanned_count()?,
            mailbox_total: profile.messages_total,
            ..ScanReport::default()
        },
        listed: 0,
    };
    let outcome = match run.walk(&source) {
        // Gmail keeps its history for a week or so: list everything again
        // (messages already read are skipped).
        Ok(End::HistoryGone) => run.walk(&Source::List),
        other => other,
    };
    // Keep what was read, whatever ended the run.
    run.save()?;
    match outcome {
        Ok(End::Finished) => run.report.done = true,
        Ok(End::Stopped | End::HistoryGone) => {}
        Err(e) if run.report.read > 0 && e.code() == ErrorCode::Network => {
            run.report
                .warnings
                .push(format!("stopped early: {e}. What was read is kept"));
        }
        Err(e) => return Err(e),
    }
    let report = run.report;
    if report.done {
        if extent.since.is_none() && extent.newest.is_none() {
            // Mail that came during the run is newer than this point.
            store.set_meta_value(COVERED, Some(ALL))?;
            store.set_meta_value(HISTORY_ID, Some(&profile.history_id))?;
        } else if !complete {
            store.set_meta_value(COVERED, Some("part"))?;
        }
    }
    Ok(report)
}

enum End {
    Finished,
    Stopped,
    HistoryGone,
}

/// Messages read but not stored yet.
#[derive(Default)]
struct Pending {
    read: Vec<String>,
    sightings: Vec<NewSighting>,
}

struct Run<'a, 'p> {
    api: Api<'a>,
    start: OffsetDateTime,
    extent: Extent,
    progress: &'p mut dyn FnMut(&ScanReport) -> bool,
    pending: Pending,
    report: ScanReport,
    /// Messages looked at in this walk, read now or before.
    listed: u32,
}

impl Run<'_, '_> {
    fn save(&mut self) -> Result<()> {
        let p = std::mem::take(&mut self.pending);
        let stored = self.api.store.record_scan(&p.read, &p.sightings)?;
        self.report.stored += stored;
        self.report.read_total = self.api.store.scanned_count()?;
        self.report.items_total = self.api.store.summary()?.total;
        Ok(())
    }

    /// The next page of ids and the token of the one after it; `None` when
    /// the history is gone.
    fn page(
        &mut self,
        source: &Source,
        token: Option<&str>,
    ) -> Result<Option<(Vec<String>, Option<String>)>> {
        let mut url = match source {
            Source::List => {
                format!("{API}/messages?maxResults=500&fields=messages/id,nextPageToken")
            }
            Source::Changes(from) => format!(
                "{API}/history?startHistoryId={from}&historyTypes=messageAdded&maxResults=500&fields=history/messagesAdded/message/id,nextPageToken"
            ),
        };
        if let Some(t) = token {
            if !is_plain(t) {
                return Err(unreadable());
            }
            url.push_str(&format!("&pageToken={t}"));
        }
        Ok(match source {
            Source::List => {
                let page: ListPage = self.api.get(&url)?.ok_or_else(unreadable)?;
                let ids = page.messages.into_iter().map(|m| m.id).collect();
                Some((ids, page.next_page_token))
            }
            Source::Changes(_) => self.api.get::<HistoryPage>(&url)?.map(|page| {
                let ids = page
                    .history
                    .into_iter()
                    .flat_map(|h| h.messages_added)
                    .map(|a| a.message.id)
                    .collect();
                (ids, page.next_page_token)
            }),
        })
    }

    fn walk(&mut self, source: &Source) -> Result<End> {
        let today = self.api.clock.now().date();
        self.listed = 0;
        let mut token: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let Some((ids, next)) = self.page(source, token.as_deref())? else {
                return Ok(End::HistoryGone);
            };
            let mut all_older = !ids.is_empty();
            for id in ids {
                if self.extent.newest.is_some_and(|n| self.listed >= n) {
                    return Ok(End::Finished);
                }
                if !is_plain(&id) {
                    return Err(unreadable());
                }
                self.listed += 1;
                // The id tells the day without reading the message (D79).
                if let (Some(since), Some(day)) =
                    (self.extent.since, date_from_gmail_id(&id, today))
                    && day < since
                {
                    continue;
                }
                all_older = false;
                let hash = message_hash(&id);
                if self.api.store.is_scanned(&hash)? || self.pending.read.contains(&hash) {
                    continue;
                }
                if self
                    .extent
                    .time_limit
                    .is_some_and(|l| self.api.clock.now() - self.start >= l)
                {
                    return Ok(End::Stopped);
                }
                let sighting = self.api.message(&id)?.and_then(|m| sort(&id, &m, today));
                self.report.read += 1;
                match sighting {
                    Some(s) => self.pending.sightings.push(s),
                    None => self.report.ignored += 1,
                }
                self.pending.read.push(hash);
                if self.pending.read.len() >= BATCH {
                    self.save()?;
                    if !(self.progress)(&self.report) {
                        return Ok(End::Stopped);
                    }
                }
            }
            // Newest first: a page of only older messages ends it.
            if next.is_none() || (all_older && matches!(source, Source::List)) {
                return Ok(End::Finished);
            }
            token = next;
        }
        Err(unreadable())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(labels: &[&str], headers: &[(&str, &str)]) -> Metadata {
        Metadata {
            label_ids: labels.iter().map(ToString::to_string).collect(),
            internal_date: Some("1700000000000".into()),
            payload: Some(Payload {
                headers: headers
                    .iter()
                    .map(|(n, v)| HeaderField {
                        name: n.to_string(),
                        value: v.to_string(),
                    })
                    .collect(),
            }),
        }
    }

    fn sorted(labels: &[&str], headers: &[(&str, &str)]) -> Option<(String, Category)> {
        let today = time::macros::date!(2026 - 01 - 01);
        sort("18c2f3a4b5d6e7f8", &metadata(labels, headers), today).map(|s| (s.site, s.category))
    }

    #[test]
    fn mail_from_people_and_the_users_own_is_ignored() {
        let person = ("From", "Alex Doe <alex@company.example>");
        for (labels, subject) in [
            (vec!["INBOX"], "Lunch?"),
            (vec!["INBOX", "CATEGORY_PERSONAL"], "Re: invoice"),
            (vec!["INBOX"], "Fwd: your order"),
            (vec!["SENT", "CATEGORY_UPDATES"], "Your order"),
            (vec!["SPAM", "CATEGORY_PROMOTIONS"], "Welcome to a prize"),
        ] {
            assert_eq!(
                sorted(&labels, &[person, ("Subject", subject)]),
                None,
                "{subject}"
            );
        }
        let friend = ("From", "Sam <sam@gmail.com>");
        assert_eq!(
            sorted(&["CATEGORY_UPDATES"], &[friend, ("Subject", "Hi")]),
            None
        );
    }

    #[test]
    fn services_are_recognised_by_subject_tab_or_automated_sender() {
        let shop = ("From", "Example Shop <hello@shop.example>");
        let robot = ("From", "no-reply+7@shop.example");
        let notable = ("From", "notifyme@shop.example");
        let cat = |l: &[&str], h: &[(&str, &str)]| sorted(l, h).map(|(_, c)| c);
        assert_eq!(
            cat(&[], &[shop, ("Subject", "Welcome to Example")]),
            Some(Category::Welcome)
        );
        assert_eq!(
            cat(&["CATEGORY_UPDATES"], &[shop]),
            Some(Category::Notification)
        );
        assert_eq!(
            cat(&["CATEGORY_PROMOTIONS"], &[shop]),
            Some(Category::Newsletter)
        );
        assert_eq!(
            cat(&[], &[shop, ("list-unsubscribe", "<x>")]),
            Some(Category::Newsletter)
        );
        assert_eq!(
            cat(&[], &[robot, ("Subject", "Hello")]),
            Some(Category::Notification)
        );
        assert_eq!(cat(&[], &[notable, ("Subject", "Hello")]), None);
        assert_eq!(
            cat(&[], &[shop, ("Subject", "Changes to our Terms of Service")]),
            Some(Category::AccountNotice)
        );
    }

    #[test]
    fn google_errors_are_read_by_reason_only() {
        let limit = reasons(br#"{"error":{"code":403,"message":"x","errors":[{"reason":"userRateLimitExceeded"}]}}"#);
        assert!(is_rate_limit(403, &limit));
        let off = reasons(br#"{"error":{"details":[{"reason":"SERVICE_DISABLED"}]}}"#);
        assert!(off.contains("SERVICE_DISABLED") && !is_rate_limit(403, &off));
        assert!(reasons(b"<html>").is_empty());
    }
}
