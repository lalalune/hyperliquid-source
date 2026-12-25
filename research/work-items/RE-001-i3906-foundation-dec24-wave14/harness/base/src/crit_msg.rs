//! Critical-message state: chain-dependent set-up. Field names are inferred.
//! Blank lines keep the node's line numbers: the message at 471 and the assertion at 648:13.
use crate::lazy_mutex::{LazyMutex, Reentrant};
use crate::{config::CONFIG, limited::LimitedDisplay, occurrences::*, u::*};
use chrono::{DateTime, Utc};
use constants::{Chain, SETTINGS};
use std::{collections::HashMap, fmt::Arguments, sync::{atomic::Ordering::Relaxed, LazyLock}, time::Instant};
#[repr(C)]
pub struct State {
    label: String,
    tag: String,
    rest: [u64; 24],
    channel: Option<String>,
    backup: Option<String>,
    more: [u64; 14],
    is_production: bool,
    crash_on_crit: bool,
}
impl State {
    #[inline(never)]
    fn new() -> Self {
        State { label: "N/A (non-production)".to_string(), tag: String::new(), rest: [0; 24], channel: None, backup: None, more: [0; 14], is_production: false, crash_on_crit: false }
    }
}
static STATE: LazyMutex<State> = LazyMutex::new("crit_msg_state", State::new);
static COUNTS: LazyMutex<HashMap<u64, u64>> = LazyMutex::new("crit_msg_n_occurrences", HashMap::new);
static POLL: LazyLock<()> = LazyLock::new(|| ());
#[repr(C)]
pub struct Options {
    pub every: Option<u64>,
    pub a: bool,
    pub bug: bool,
    pub c: bool,
    pub validators_only: bool,
    pub unless_paused: bool,
    pub after_start: bool,
}
fn dropped(args: Arguments<'_>) {

























































    let site = Site { fln: file!(), line: line!() };
    if let Some(n) = occurrence(site, Instant::now()) {
        eprintln!("[error] {} n_occurrences={}", LimitedDisplay(format_args!("dropping alert: {}", args)), n);
    }
}
fn below(every: u64, args: Arguments<'_>, site: Site, now: DateTime<Utc>) -> bool {
    match COUNTS.with(|c| bump(c, &site, &now)) {
        Err(_) => { dropped(args); true }
        Ok(n) => {
            LazyLock::force(&BUILD_MODE);
            n < every
        }
    }
}
#[inline(never)]
fn bump(c: &mut HashMap<u64, u64>, site: &Site, now: &DateTime<Utc>) -> u64 {
    let n = c.entry(site.line as u64 + now.timestamp() as u64).or_insert(0);
    *n += 1;
    *n
}
#[inline(never)]
fn send(a: String, b: String) { std::hint::black_box((a, b)); }
#[track_caller]
pub fn emit(options: &Options, args: Arguments<'_>) {
    let text = args;
    let now = Utc::now();
    let every = options.every;
    let a = options.a;
    let is_bug = options.bug;
    let bug = is_bug;
    let c = options.c;
    let Options { validators_only, unless_paused, after_start, .. } = *options;
    if validators_only && !matches!(SETTINGS.program, 14 | 15 | 31) {
        return;
    }
    if BACKGROUND.get() && matches!(SETTINGS.program, 1 | 2 | 6 | 7 | 8 | 10 | 11 | 12 | 13 | 16 | 19 | 20 | 26) {
        return;
    }
    if unless_paused && PAUSED.load(Relaxed) {
        return;
    }
    if after_start && in_grace() {
        return;
    }
    let args = if is_bug { format_args!("BUG: {}", text) } else { args };
    let site = Site::from(std::panic::Location::caller());
    if let Some(every) = every {
        if below(every, args, site, now) {
            return;
        }
    }
    match STATE.with(|s| s.handle(args, a, bug, bug || c, site, now)) {
        Err(_) => dropped(args),
        Ok(None) => (),
        Ok(Some((a, b))) => { std::thread::spawn(move || send(a, b)); }
    }
}







































































































































































































































































































pub fn configure(chain: Chain, role: &str) {
    let kind = chain as u8;
    LazyLock::force(&START);
    let channel = match kind {
        0 => return,
        1 => CONFIG.sandbox.clone(),
        2 => CONFIG.testnet.clone(),
        _ => CONFIG.mainnet.clone(),
    };
    let backup = match kind {
        0 => return,
        1 => channel.clone(),
        _ => CONFIG.mainnet.clone(),
    };
    let (ip, local) = addresses();
    if STATE.with(|s| {
        s.is_production = true;
        s.label = format!("{role} chain={chain} ips=[{ip} {local}]");
        s.channel = channel;
        s.backup = backup;
        s.check();
        s.tag = role.to_string().replace(' ', "_");
    }).is_err() {
        let site = Site { fln: file!(), line: line!() };
        if let Some(n) = occurrence(site, Instant::now()) {
            eprintln!("[error] {} n_occurrences={}", LimitedDisplay(format_args!("crit msg initialization not applied")), n);
        }
    }
    LazyLock::force(&POLL);
}







































































































































































impl State {
    fn check(&self) {
        {
            assert!(!(self.is_production && self.crash_on_crit));
        }
    }
}
impl State {
    #[inline(never)]
    #[track_caller]
    fn handle(&mut self, args: Arguments<'_>, _a: bool, bug: bool, page: bool, site: Site, now: DateTime<Utc>) -> Option<(String, String)> {
        std::hint::black_box((&self.label, args.as_str(), bug, page, site.line, now, std::panic::Location::caller()));
        std::hint::black_box(None)
    }
}
