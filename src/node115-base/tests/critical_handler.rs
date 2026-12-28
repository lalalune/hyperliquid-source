//! Node #115 handler paths from the call at 0x1544a59.
use node115_base::critical_handler::{Context, CriticalHandler, Message, Outcome, Settings};
use node115_base::lock_id::CodeLocation;
use node115_base::time::{NaiveDateTime, from_unix_millis};
use std::fmt;
use std::time::Duration;

const SITE: CodeLocation = CodeLocation {
    fln: "a.rs",
    line: 81,
};
const PRODUCTION: Settings<'static> = Settings {
    label: "worker",
    destinations: [Some("zero"), Some("one")],
    is_production: true,
    crash_on_crit: false,
};

#[derive(Default)]
struct Trace {
    ignored: bool,
    reload_to: Option<bool>,
    tag: u8,
    events: Vec<String>,
    reports: Vec<(String, Option<u64>)>,
}

impl Context for Trace {
    fn ignored(&mut self, time: &NaiveDateTime, text: &str) -> bool {
        assert!(text.starts_with(&format!("{time} label=worker: ")));
        self.events.push("match".into());
        self.ignored
    }
    fn aws_name_tag(&mut self) -> u8 {
        self.events.push("config".into());
        self.tag
    }
    fn report(&mut self, text: fmt::Arguments<'_>, swallowed: Option<u64>) {
        self.events.push("report".into());
        self.reports.push((text.to_string(), swallowed));
    }
    fn reload_ignore_rules(&mut self) {
        self.events.push("reload".into());
        if let Some(value) = self.reload_to.take() {
            self.ignored = value;
        }
    }
}

fn input(ms: u64, first: bool, second: bool) -> Message<'static> {
    Message {
        site: SITE,
        time: from_unix_millis(ms).unwrap(),
        first,
        second,
        body: format_args!("event"),
    }
}

#[test]
fn production_uses_the_old_rules_and_returns_the_timestamped_text() {
    let mut h = CriticalHandler::default();
    let mut trace = Trace {
        reload_to: Some(true),
        ..Trace::default()
    };
    let result = h.handle(input(0, true, false), &PRODUCTION, &mut trace);
    assert_eq!(trace.events, ["match", "config", "report", "reload"]);
    assert_eq!(
        trace.reports,
        [(
            "Alerting if slack configured: label=worker: event ".into(),
            None
        )]
    );
    assert_eq!(
        result,
        Outcome::Deliver {
            destination: "one".into(),
            text: "1970-01-01 00:00:00 label=worker: event".into(),
        }
    );
    trace.events.clear();
    let ignored = Message {
        body: format_args!("different"),
        ..input(300_001, true, false)
    };
    assert_eq!(
        h.handle(ignored, &PRODUCTION, &mut trace),
        Outcome::NoDelivery
    );
    assert_eq!(trace.events, ["match"]);
    let (all, ignored) = h.site(SITE).unwrap();
    assert!(*ignored);
    assert_eq!(all.first_message, "label=worker: event");
    assert_eq!(all.count, 2);
    assert_eq!(all.first_time, input(0, false, false).time);
    assert_eq!(all.last_time, input(300_001, false, false).time);
    assert_eq!(h.total(true), 2);
    assert_eq!(h.selected(SITE).unwrap().count, 1);
    trace.ignored = false;
    assert!(matches!(
        h.handle(input(300_001, true, false), &PRODUCTION, &mut trace),
        Outcome::Deliver { .. }
    ));
    assert!(!h.site(SITE).unwrap().1);
    assert_eq!(h.selected(SITE).unwrap().count, 2);
}

#[test]
fn a_short_match_restores_the_drain_but_keeps_its_own_statistics() {
    let mut h = CriticalHandler::default();
    let mut trace = Trace::default();
    let _ = h.handle(input(0, false, true), &PRODUCTION, &mut trace);
    let short = Message {
        body: format_args!("selected"),
        ..input(0, true, false)
    };
    let _ = h.handle(short, &PRODUCTION, &mut trace);
    assert_eq!(
        trace.reports[1],
        (
            "label=worker: selected (not alerting because alerted recently)".into(),
            Some(0)
        )
    );
    trace.events.clear();
    struct Unprintable;
    impl fmt::Display for Unprintable {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("the suppressed path formatted its input")
        }
    }
    for ms in [1, 1_000] {
        let message = Message {
            body: format_args!("{Unprintable}"),
            ..input(ms, true, true)
        };
        assert_eq!(
            h.handle(message, &PRODUCTION, &mut trace),
            Outcome::NoDelivery
        );
    }
    assert!(trace.events.is_empty());
    assert_eq!(h.total(true), 1);
    trace.ignored = true;
    let _ = h.handle(input(1_001, true, true), &PRODUCTION, &mut trace);
    trace.ignored = false;
    let _ = h.handle(input(1_001, true, true), &PRODUCTION, &mut trace);
    assert_eq!(trace.events, ["match", "match", "config", "report"]);
    assert_eq!(trace.reports[2].1, Some(2));
    assert_eq!((h.total(true), h.total(false)), (3, 1));
    let all = &h.site(SITE).unwrap().0;
    assert_eq!(all.count, 4);
    assert_eq!(all.first_message, "label=worker: event");
    let selected = h.selected(SITE).unwrap();
    assert_eq!(selected.count, 2);
    assert_eq!(selected.first_message, "label=worker: selected");
    assert_eq!(selected.last_time, input(1_001, true, true).time);
}

#[test]
fn repeat_flags_separate_keys_but_statistics_use_only_file_and_line() {
    let mut h = CriticalHandler::default();
    let mut trace = Trace::default();
    for (first, second, dest) in [(false, false, "zero"), (false, true, "one")] {
        let result = h.handle(input(0, first, second), &PRODUCTION, &mut trace);
        assert!(matches!(result, Outcome::Deliver { destination, .. } if destination == dest));
    }
    for site in [
        CodeLocation { line: 82, ..SITE },
        CodeLocation {
            fln: "b.rs",
            ..SITE
        },
    ] {
        let _ = h.handle(
            Message {
                site,
                ..input(0, true, false)
            },
            &PRODUCTION,
            &mut trace,
        );
        assert_eq!(h.site(site).unwrap().0.count, 1);
        assert_eq!(h.selected(site).unwrap().count, 1);
    }
    assert_eq!(h.site(SITE).unwrap().0.count, 2);
    assert!(h.selected(SITE).is_none());
}

#[test]
fn empty_destination_is_present_and_missing_destination_still_reloads() {
    let settings = Settings {
        destinations: [Some(""), None],
        ..PRODUCTION
    };
    let mut h = CriticalHandler::default();
    let mut trace = Trace::default();
    let result = h.handle(input(0, false, false), &settings, &mut trace);
    assert!(matches!(result, Outcome::Deliver { destination, .. } if destination.is_empty()));
    assert_eq!(
        h.handle(input(0, false, true), &settings, &mut trace),
        Outcome::NoDelivery
    );
    assert_eq!(
        trace.events,
        ["match", "report", "reload", "match", "report", "reload"]
    );
}

#[test]
fn nonproduction_and_crash_are_checked_only_on_long_misses() {
    for crash in [false, true] {
        let settings = Settings {
            is_production: false,
            crash_on_crit: crash,
            ..PRODUCTION
        };
        let mut h = CriticalHandler::default();
        let mut trace = Trace::default();
        let expected = if crash {
            Outcome::CrashAfter(Duration::from_secs(5))
        } else {
            Outcome::NoDelivery
        };
        assert_eq!(
            h.handle(input(0, false, false), &settings, &mut trace),
            expected
        );
        assert_eq!(trace.events, ["match"]);
        assert_eq!(
            h.handle(input(0, false, false), &settings, &mut trace),
            Outcome::NoDelivery
        );
        assert_eq!(trace.events, ["match", "match", "report"]);
    }
}

#[test]
fn diagnostic_limit_does_not_truncate_the_delivery_or_retained_text() {
    let mut h = CriticalHandler::default();
    let mut trace = Trace::default();
    let large = "é".repeat(6_000);
    let event = Message {
        body: format_args!("{large}"),
        ..input(0, true, false)
    };
    let result = h.handle(event, &PRODUCTION, &mut trace);
    assert!(matches!(result, Outcome::Deliver { text, .. } if text.ends_with(&large)));
    assert!(h.site(SITE).unwrap().0.first_message.ends_with(&large));
    let report = &trace.reports[0].0;
    assert!(report.ends_with("[...]"));
    assert!((10_004..=10_005).contains(&report.len()));
}
