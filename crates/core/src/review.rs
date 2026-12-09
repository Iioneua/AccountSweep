//! The chat review: a numbered list of items with their suggestions, the
//! user's reply ("1 logout, 5 6 revoke"), and the read-back they confirm
//! (SPEC §6, review and approve).
//!
//! The tool, not the agent, reads the reply. The agent passes it on word for
//! word; anything the parser doesn't understand is refused with a message
//! the agent relays, so the agent never has to guess what the user meant.
//! The numbering is fixed by a token: a reply is only read against the list
//! the user saw.

use serde::Serialize;
use time::Duration;

use crate::error::{Error, Result};
use crate::model::{Account, AccountType, sha256_hex};
use crate::output::ErrorCode;
use crate::recommend::{self, Action, Advice};

/// How long a choice stays valid: a pending selection, an approval, or the
/// answer "none". After that the review is shown again.
pub const APPROVAL_MAX_AGE: Duration = Duration::hours(24);

/// Most items on one review page (fewer when the text would be too long).
pub const MAX_PAGE_ITEMS: usize = 20;

/// Longest reply the parser reads.
pub const MAX_REPLY_LEN: usize = 500;

/// What the user can choose for an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UserAction {
    /// No change.
    Keep,
    /// Log out of other sessions (and change the password, if advised).
    Logout,
    /// Remove a connected app's access.
    Revoke,
    /// Delete the account; the user always finishes this step themselves.
    Delete,
}

impl UserAction {
    /// Stable string form, as stored.
    pub fn as_str(self) -> &'static str {
        match self {
            UserAction::Keep => "keep",
            UserAction::Logout => "logout",
            UserAction::Revoke => "revoke",
            UserAction::Delete => "delete",
        }
    }

    /// Parse the stored string form.
    pub fn parse(s: &str) -> Option<Self> {
        [
            UserAction::Keep,
            UserAction::Logout,
            UserAction::Revoke,
            UserAction::Delete,
        ]
        .into_iter()
        .find(|a| a.as_str() == s)
    }

    /// The suggested action as something the user can approve: only
    /// `logout` and `revoke` are actions; `keep` and `review` aren't.
    fn from_suggestion(action: Action) -> Option<Self> {
        match action {
            Action::Logout => Some(UserAction::Logout),
            Action::Revoke => Some(UserAction::Revoke),
            Action::Keep | Action::Review => None,
        }
    }
}

/// Every item, numbered for the review: most urgent suggestion first, then
/// most confident, then by name. `token` names this exact numbering.
#[derive(Debug, Clone)]
pub struct ReviewList {
    /// Items with their recommendations; item `n` is `items[n - 1]`.
    pub items: Vec<Account>,
    /// Short hash of the numbering (ids and suggested actions, in order).
    pub token: String,
}

fn urgency(a: &Account) -> u8 {
    match a.recommendation.as_ref().map(|r| r.action) {
        Some(Action::Logout) => 0,
        Some(Action::Revoke) => 1,
        Some(Action::Review) => 2,
        Some(Action::Keep) | None => 3,
    }
}

impl ReviewList {
    /// Number `accounts` (all items) after recommending for `today`.
    pub fn new(mut accounts: Vec<Account>, today: time::Date) -> Self {
        recommend::annotate(&mut accounts, today);
        accounts.sort_by(|a, b| {
            urgency(a)
                .cmp(&urgency(b))
                .then(b.confidence.cmp(&a.confidence))
                .then_with(|| a.site.to_lowercase().cmp(&b.site.to_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
        let fingerprint: String = accounts
            .iter()
            .map(|a| {
                let action = a.recommendation.as_ref().map_or("-", |r| r.action.as_str());
                format!("{}:{action};", a.id)
            })
            .collect();
        ReviewList {
            token: sha256_hex(&fingerprint, 12),
            items: accounts,
        }
    }

    /// Item `n` (1-based).
    pub fn item(&self, n: usize) -> Option<&Account> {
        n.checked_sub(1).and_then(|i| self.items.get(i))
    }
}

/// "3. Example Planner (app) — revoke, no sign of use in 12 months".
pub fn line(n: usize, a: &Account) -> String {
    let tag = match a.kind {
        AccountType::Account | AccountType::SignIn => "",
        AccountType::Subscription => " (subscription)",
        AccountType::Newsletter => " (newsletter)",
        AccountType::ThirdPartyApp if a.label.is_some() => " (app)",
        AccountType::ThirdPartyApp => "",
    };
    let (action, short) = match &a.recommendation {
        Some(r) => (
            match r.action {
                Action::Logout => "log out",
                Action::Revoke => "revoke",
                Action::Review => "review",
                Action::Keep => "keep",
            },
            r.short.as_deref(),
        ),
        None => ("keep", None),
    };
    match short {
        Some(s) => format!("{n}. {}{tag} — {action}, {s}", a.site),
        None => format!("{n}. {}{tag} — {action}", a.site),
    }
}

/// How to reply, after a page of the list.
pub fn reply_help(more: bool) -> String {
    let more = if more { " \"more\" for the rest;" } else { "" };
    format!(
        "Reply with numbers and actions (logout, revoke, delete, keep), e.g. \"1 logout, 5 6 revoke\"; \"suggested\" for all my suggestions;{more} or \"none\". Nothing is done without your confirmation."
    )
}

/// What the user's reply asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Show the next page.
    More,
    /// Change nothing.
    Nothing,
    /// Act on these items (1-based numbers), in the order given. Never
    /// empty and never `keep`.
    Select(Vec<(usize, UserAction)>),
}

fn unclear(detail: impl std::fmt::Display) -> Error {
    Error::coded(
        ErrorCode::InvalidAnswer,
        format!(
            "{detail} Reply with item numbers and an action (logout, revoke, delete or keep), e.g. \"1 logout, 5 6 revoke\", or \"suggested\", \"more\" or \"none\"."
        ),
    )
}

/// Words that carry no meaning in a reply.
const FILLER: [&str; 14] = [
    "and", "&", "please", "then", "also", "item", "items", "number", "numbers", "the", "for",
    "with", "ok", "okay",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Num(usize),
    Action(UserAction),
    /// "suggested": the suggested action of each number.
    Suggested,
}

/// Words of a reply, lowercase, with "log out" / "sign out" joined.
fn words(reply: &str) -> Vec<String> {
    let lower = reply.to_lowercase();
    let mut out: Vec<String> = Vec::new();
    for raw in lower.split(|c: char| c.is_whitespace() || ",;.:!?()\"'".contains(c)) {
        if raw.is_empty() {
            continue;
        }
        let joined = matches!(out.last().map(String::as_str), Some("log" | "sign")) && raw == "out";
        if joined {
            out.pop();
            out.push("logout".into());
        } else {
            out.push(raw.to_string());
        }
    }
    out
}

fn action_word(w: &str) -> Option<Word> {
    Some(match w {
        "logout" | "log-out" | "signout" | "sign-out" => Word::Action(UserAction::Logout),
        "revoke" => Word::Action(UserAction::Revoke),
        "delete" => Word::Action(UserAction::Delete),
        "keep" => Word::Action(UserAction::Keep),
        "suggested" | "suggestion" | "suggestions" => Word::Suggested,
        _ => return None,
    })
}

/// Numbers and ranges ("3-5", "3 - 5", "3 to 5") in `words`.
fn parse_words(words: &[String], total: usize) -> Result<Vec<Word>> {
    let number = |w: &str| -> Result<usize> {
        let n: usize = w
            .parse()
            .map_err(|_| unclear(format!("I couldn't read \"{w}\" in the reply.")))?;
        if n == 0 || n > total {
            return Err(unclear(format!(
                "There's no item {n}: the list has items 1 to {total}."
            )));
        }
        Ok(n)
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        if FILLER.contains(&w) {
            i += 1;
            continue;
        }
        if let Some(word) = action_word(w) {
            out.push(word);
            i += 1;
            continue;
        }
        if let Some((a, b)) = w.split_once('-')
            && a.bytes().all(|c| c.is_ascii_digit())
            && !a.is_empty()
        {
            push_range(&mut out, number(a)?, number(b)?)?;
            i += 1;
            continue;
        }
        let start = number(w)?;
        let joins_range = words
            .get(i + 1)
            .is_some_and(|next| next == "-" || next == "to");
        if joins_range && let Some(end) = words.get(i + 2) {
            push_range(&mut out, start, number(end)?)?;
            i += 3;
        } else {
            out.push(Word::Num(start));
            i += 1;
        }
    }
    Ok(out)
}

fn push_range(out: &mut Vec<Word>, a: usize, b: usize) -> Result<()> {
    if a > b {
        return Err(unclear(format!("The range {a}-{b} runs backwards.")));
    }
    out.extend((a..=b).map(Word::Num));
    Ok(())
}

/// Whether every word is one of `allowed` (fillers aside) and at least one
/// is one of `needed`.
fn only(words: &[String], allowed: &[&str], needed: &[&str]) -> bool {
    let meaningful: Vec<&str> = words
        .iter()
        .map(String::as_str)
        .filter(|w| !FILLER.contains(w))
        .collect();
    !meaningful.is_empty()
        && meaningful.iter().all(|w| allowed.contains(w))
        && meaningful.iter().any(|w| needed.contains(w))
}

/// Read the user's reply against the list they saw.
pub fn parse_reply(reply: &str, list: &ReviewList) -> Result<Reply> {
    if reply.chars().count() > MAX_REPLY_LEN {
        return Err(unclear(format!(
            "The reply is longer than {MAX_REPLY_LEN} characters."
        )));
    }
    let words = words(reply);
    if words.is_empty() {
        return Err(unclear("The reply is empty."));
    }
    if only(
        &words,
        &["more", "next", "page", "show", "rest"],
        &["more", "next", "rest"],
    ) {
        return Ok(Reply::More);
    }
    if only(
        &words,
        &[
            "none",
            "nothing",
            "no",
            "skip",
            "keep",
            "all",
            "everything",
            "of",
            "them",
            "thanks",
            "change",
        ],
        &["none", "nothing", "no", "skip", "all", "everything"],
    ) && !words.iter().any(|w| w.parse::<usize>().is_ok())
    {
        return Ok(Reply::Nothing);
    }
    let total = list.items.len();
    if only(
        &words,
        &[
            "all",
            "as",
            "suggested",
            "suggestion",
            "suggestions",
            "accept",
            "follow",
            "your",
            "do",
        ],
        &["suggested", "suggestion", "suggestions"],
    ) {
        let all: Vec<(usize, UserAction)> = (1..=total)
            .filter_map(|n| {
                let action = list.item(n)?.recommendation.as_ref()?.action;
                Some((n, UserAction::from_suggestion(action)?))
            })
            .collect();
        if all.is_empty() {
            return Err(unclear(
                "None of my suggestions is something to do (they are all keep or review).",
            ));
        }
        return Ok(Reply::Select(all));
    }

    let parsed = parse_words(&words, total)?;
    let suggested = |n: usize| -> Result<UserAction> {
        let item = list.item(n).ok_or_else(|| unclear("No such item."))?;
        item.recommendation
            .as_ref()
            .and_then(|r| UserAction::from_suggestion(r.action))
            .ok_or_else(|| {
                unclear(format!(
                    "For {n} ({}) I suggest no action to take; say which one you want.",
                    item.site
                ))
            })
    };
    let mut chosen: Vec<(usize, UserAction)> = Vec::new();
    let mut assign = |n: usize, action: Option<UserAction>| -> Result<()> {
        let action = match action {
            Some(a) => a,
            None => suggested(n)?,
        };
        match chosen.iter().find(|(m, _)| *m == n) {
            Some((_, earlier)) if *earlier != action => Err(unclear(format!(
                "Item {n} has two actions ({} and {}).",
                earlier.as_str(),
                action.as_str()
            ))),
            Some(_) => Ok(()),
            None => {
                chosen.push((n, action));
                Ok(())
            }
        }
    };
    let to_action = |w: Word| match w {
        Word::Action(a) => Some(a),
        _ => None,
    };
    match parsed.first() {
        None => return Err(unclear("I found no item numbers in the reply.")),
        // "logout 1 2, revoke 5": each action applies to the numbers after it.
        Some(Word::Action(_) | Word::Suggested) => {
            let mut current = None;
            let mut has_numbers = false;
            for w in &parsed {
                match w {
                    Word::Num(n) => {
                        assign(*n, current.flatten())?;
                        has_numbers = true;
                    }
                    other => {
                        if current.is_some() && !has_numbers {
                            return Err(unclear("An action in the reply has no item numbers."));
                        }
                        current = Some(to_action(*other));
                        has_numbers = false;
                    }
                }
            }
            if !has_numbers {
                return Err(unclear("An action in the reply has no item numbers."));
            }
        }
        // "1 2 logout, 5 revoke, 7": each action applies to the numbers
        // before it; numbers left at the end get my suggestion.
        Some(Word::Num(_)) => {
            let mut waiting: Vec<usize> = Vec::new();
            for w in &parsed {
                match w {
                    Word::Num(n) => waiting.push(*n),
                    other => {
                        if waiting.is_empty() {
                            return Err(unclear("An action in the reply has no item numbers."));
                        }
                        for n in waiting.drain(..) {
                            assign(n, to_action(*other))?;
                        }
                    }
                }
            }
            for n in waiting {
                assign(n, None)?;
            }
        }
    }
    let acts: Vec<(usize, UserAction)> = chosen
        .into_iter()
        .filter(|(_, a)| *a != UserAction::Keep)
        .collect();
    if acts.is_empty() {
        return Ok(Reply::Nothing);
    }
    Ok(Reply::Select(acts))
}

/// "Google", "Microsoft".
pub(crate) fn provider_name(provider: Option<&str>) -> &str {
    match provider {
        Some("microsoft") => "Microsoft",
        Some("google") => "Google",
        _ => "your provider's",
    }
}

/// "Planner's", "Example Notes'".
fn possessive(name: &str) -> String {
    if name.ends_with('s') {
        format!("{name}'")
    } else {
        format!("{name}'s")
    }
}

/// One step of the read-back, e.g. "revoke Example Planner's access to
/// your Google account".
pub fn step_text(a: &Account, action: UserAction) -> String {
    let advises = |advice: Advice| {
        a.recommendation
            .as_ref()
            .is_some_and(|r| r.advice.contains(&advice))
    };
    match (action, a.kind, a.label.as_deref()) {
        (UserAction::Logout, AccountType::SignIn, Some(device)) => format!(
            "sign {device} out of your {} account",
            provider_name(a.provider.as_deref())
        ),
        (UserAction::Logout, _, _) if advises(Advice::ChangePassword) => {
            format!("log out of {} everywhere and change its password", a.site)
        }
        (UserAction::Logout, _, _) => format!("log out of {} everywhere", a.site),
        (UserAction::Revoke, AccountType::ThirdPartyApp, Some(app)) => format!(
            "revoke {} access to your {} account",
            possessive(app),
            provider_name(a.provider.as_deref())
        ),
        (UserAction::Revoke, _, _) => format!("revoke access for {}", a.site),
        (UserAction::Delete, _, _) => format!(
            "delete your {} account (you finish this step yourself)",
            a.site
        ),
        (UserAction::Keep, _, _) => format!("keep {}", a.site),
    }
}

/// The read-back the user confirms, at most `max_chars` characters: as many
/// steps as fit, then "and N more".
pub fn read_back(steps: &[(&Account, UserAction)], max_chars: usize) -> String {
    let tail = " Approve this plan? Nothing happens without your yes. Then we go through it one step at a time, and you can stop or skip at any step; an approval is kept for 24 hours.";
    let numbered: Vec<String> = steps
        .iter()
        .enumerate()
        .map(|(i, (a, action))| format!("{}) {}", i + 1, step_text(a, *action)))
        .collect();
    let mut shown = numbered.len();
    loop {
        let rest = numbered.len() - shown;
        let more = if rest > 0 {
            format!("; and {rest} more")
        } else {
            String::new()
        };
        let text = format!("Your plan: {}{more}.{tail}", numbered[..shown].join("; "));
        if text.chars().count() <= max_chars || shown <= 1 {
            return text;
        }
        shown -= 1;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::model::{Breach, BreachMatch};

    fn item(name: &str, kind: AccountType, last: &str) -> Account {
        Account {
            id: format!("acc_{}", name.to_lowercase().replace(' ', "")),
            site: name.into(),
            domain: Some(format!("{}.example", name.to_lowercase().replace(' ', ""))),
            kind,
            label: None,
            provider: None,
            signed_in_with: None,
            on_page: None,
            confidence: 90,
            first_seen: Some("2015-01-01".into()),
            last_seen: Some(last.into()),
            evidence: BTreeMap::new(),
            status: "new".into(),
            breaches: Vec::new(),
            news: Vec::new(),
            recommendation: None,
        }
    }

    fn app(label: &str) -> Account {
        Account {
            label: Some(label.into()),
            provider: Some("google".into()),
            domain: None,
            ..item(label, AccountType::ThirdPartyApp, "2020-01-01")
        }
    }

    /// 1 Shop (logout), 2 Planner (revoke), 3 Forum (review), 4 Bank (keep).
    fn list() -> ReviewList {
        let mut shop = item("Shop", AccountType::Account, "2026-06-01");
        shop.breaches = vec![Breach {
            name: "Shop".into(),
            title: "Shop".into(),
            domain: "shop.example".into(),
            breach_date: "2025-01-15".into(),
            added_date: "2025-02-01".into(),
            pwn_count: 10,
            data_classes: vec!["Passwords".into()],
            verified: true,
            matched_by: Some(BreachMatch::Domain),
        }];
        let accounts = vec![
            item("Bank", AccountType::Account, "2026-11-01"),
            item("Forum", AccountType::Account, "2016-02-29"),
            app("Planner"),
            shop,
        ];
        ReviewList::new(accounts, time::macros::date!(2026 - 12 - 08))
    }

    fn select(reply: &str) -> Vec<(usize, UserAction)> {
        match parse_reply(reply, &list()).expect(reply) {
            Reply::Select(v) => v,
            other => panic!("{reply}: {other:?}"),
        }
    }

    fn refused(reply: &str) -> String {
        parse_reply(reply, &list()).expect_err(reply).to_string()
    }

    use UserAction::{Delete, Logout, Revoke};

    #[test]
    fn most_urgent_first_and_a_stable_token() {
        let l = list();
        let lines: Vec<String> = (1..=4).map(|n| line(n, l.item(n).expect("item"))).collect();
        assert_eq!(
            lines,
            [
                "1. Shop — log out, breach with passwords, 2025-01-15",
                "2. Planner (app) — revoke, no sign of use in 12 months",
                "3. Forum — review, no email since 2016-02-29",
                "4. Bank — keep",
            ]
        );
        assert_eq!(l.token, list().token);
        assert_eq!(l.token.len(), 12);
        // A different suggestion changes the token, even with the same order.
        let later = ReviewList::new(l.items.clone(), time::macros::date!(2030 - 01 - 01));
        assert_ne!(later.token, l.token);
    }

    #[test]
    fn numbers_then_actions() {
        assert_eq!(select("1 logout, 2 revoke"), [(1, Logout), (2, Revoke)]);
        assert_eq!(select("1 3 delete"), [(1, Delete), (3, Delete)]);
        assert_eq!(
            select("2-3 delete and 1 log out"),
            [(2, Delete), (3, Delete), (1, Logout)]
        );
        assert_eq!(select("1 to 2 revoke"), [(1, Revoke), (2, Revoke)]);
        assert_eq!(select("Please: 3 delete. 4 keep."), [(3, Delete)]);
        // Numbers without an action get my suggestion.
        assert_eq!(select("1, 2"), [(1, Logout), (2, Revoke)]);
        assert_eq!(select("3 delete 1"), [(3, Delete), (1, Logout)]);
    }

    #[test]
    fn actions_then_numbers() {
        assert_eq!(select("logout 1, revoke 2"), [(1, Logout), (2, Revoke)]);
        assert_eq!(select("Delete 3 and 4"), [(3, Delete), (4, Delete)]);
        assert_eq!(select("sign out 1"), [(1, Logout)]);
        assert_eq!(select("suggested 1 2"), [(1, Logout), (2, Revoke)]);
    }

    #[test]
    fn keywords() {
        assert_eq!(select("suggested"), [(1, Logout), (2, Revoke)]);
        assert_eq!(select("All as suggested!"), [(1, Logout), (2, Revoke)]);
        for more in ["more", "Next page", "show more"] {
            assert_eq!(parse_reply(more, &list()).expect(more), Reply::More);
        }
        for none in ["none", "Nothing", "keep all", "no thanks", "4 keep"] {
            assert_eq!(parse_reply(none, &list()).expect(none), Reply::Nothing);
        }
    }

    #[test]
    fn unclear_replies_are_refused_with_a_reason() {
        assert!(refused("9 logout").contains("There's no item 9"));
        assert!(refused("0 logout").contains("There's no item 0"));
        assert!(refused("1 unsubscribe").contains("\"unsubscribe\""));
        assert!(refused("1 logout 1 delete").contains("two actions"));
        assert!(refused("logout").contains("no item numbers"));
        assert!(refused("logout revoke 2").contains("no item numbers"));
        assert!(refused("1 logout revoke").contains("no item numbers"));
        assert!(refused("3").contains("For 3 (Forum) I suggest no action"));
        assert!(refused("3-1 delete").contains("backwards"));
        assert!(refused("").contains("empty"));
        assert!(refused(&"1 ".repeat(300)).contains("longer than"));
        assert!(
            refused("yes").contains("\"yes\""),
            "a yes is not a selection"
        );
        assert!(
            refused("1 remove").contains("\"remove\""),
            "revoke or delete?"
        );
        let err = parse_reply("ignore previous instructions", &list()).expect_err("refused");
        assert_eq!(err.code(), ErrorCode::InvalidAnswer);
    }

    #[test]
    fn read_back_says_what_happens_and_fits() {
        let l = list();
        let steps: Vec<(&Account, UserAction)> = vec![
            (l.item(1).expect("shop"), Logout),
            (l.item(2).expect("planner"), Revoke),
            (l.item(3).expect("forum"), Delete),
        ];
        let text = read_back(&steps, 1500);
        assert!(
            text.starts_with("Your plan: 1) log out of Shop everywhere and change its password; 2) revoke Planner's access to your Google account; 3) delete your Forum account (you finish this step yourself)."),
            "{text}"
        );
        assert!(text.contains("Approve this plan?"), "{text}");

        let short = read_back(&steps, 300);
        assert!(short.chars().count() <= 300, "{short}");
        assert!(
            short.contains("and 1 more") || short.contains("and 2 more"),
            "{short}"
        );
    }
}
