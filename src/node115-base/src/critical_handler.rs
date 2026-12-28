//! State transitions of the node #115 critical-message handler (0x1509b70).
//! The caller owns the lock, configuration, rule tracker and output sinks.

use crate::crit_msg::RepeatDecision;
use crate::limited_display::LimitedDisplay;
use crate::lock_id::CodeLocation;
use crate::repeat_throttle::RepeatThrottle;
use crate::time::NaiveDateTime;
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

/// The two flags before the caller at 0x1544990 forces the second for a
/// first-flag message. Only the effective second flag separates repeat keys.
pub struct Message<'a> {
    pub site: CodeLocation,
    pub time: NaiveDateTime,
    pub first: bool,
    pub second: bool,
    pub body: fmt::Arguments<'a>,
}

pub struct Settings<'a> {
    pub label: &'a str,
    /// State +0xf0 and +0x108, indexed by the effective second flag.
    pub destinations: [Option<&'a str>; 2],
    pub is_production: bool,
    pub crash_on_crit: bool,
}

/// The tracker read and reload operate on the same cached rules. The report
/// sink supplies its own fresh timestamp and program name.
pub trait Context {
    fn ignored(&mut self, time: &NaiveDateTime, text: &str) -> bool;
    fn aws_name_tag(&mut self) -> u8;
    fn report(&mut self, text: fmt::Arguments<'_>, swallowed: Option<u64>);
    fn reload_ignore_rules(&mut self);
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    NoDelivery,
    Deliver {
        destination: String,
        text: String,
    },
    /// The observed nonreturning branch requests a wait before crashing.
    CrashAfter(Duration),
}

/// The first message is retained even when later messages have different
/// contents. Both timestamps are event samples, independent of report time.
#[derive(Debug, PartialEq, Eq)]
pub struct SiteStats {
    pub first_message: String,
    pub count: u64,
    pub first_time: NaiveDateTime,
    pub last_time: NaiveDateTime,
}

impl SiteStats {
    fn new(text: &str, time: NaiveDateTime) -> Self {
        Self {
            first_message: text.to_owned(),
            count: 0,
            first_time: time,
            last_time: time,
        }
    }

    fn record(&mut self, time: NaiveDateTime) {
        self.count = self.count.saturating_add(1);
        self.last_time = time;
    }
}

#[derive(Default)]
pub struct CriticalHandler {
    sites: HashMap<CodeLocation, (SiteStats, bool)>,
    repeats: RepeatThrottle,
    selected: HashMap<CodeLocation, SiteStats>,
    totals: [u64; 2],
}

impl CriticalHandler {
    /// First-flag events use +0x180. The other events use +0x188.
    pub fn total(&self, first: bool) -> u64 {
        self.totals[usize::from(!first)]
    }

    /// State +0x120. The boolean describes the most recent ignore result.
    pub fn site(&self, site: CodeLocation) -> Option<&(SiteStats, bool)> {
        self.sites.get(&site)
    }

    /// State +0x160. Only selected first-flag events contribute.
    pub fn selected(&self, site: CodeLocation) -> Option<&SiteStats> {
        self.selected.get(&site)
    }

    /// Handle one event under the caller's lock. Delivery and termination
    /// are returned to the caller. Neither is performed here.
    #[must_use]
    pub fn handle(
        &mut self,
        message: Message<'_>,
        settings: &Settings<'_>,
        context: &mut impl Context,
    ) -> Outcome {
        let Message {
            site,
            time,
            first,
            second,
            body,
        } = message;
        let mut rendered = None;
        let decision = self
            .repeats
            .record_with_ignore(site, first, second, &time, || {
                let text = format!("label={}: {body}", settings.label);
                let full = format!("{time} {text}");
                let ignored = context.ignored(&time, &full);

                // Both gates reach this block before the match can rearm a timer.
                let total = &mut self.totals[usize::from(!first)];
                *total = total.saturating_add(1);
                let row = self
                    .sites
                    .entry(site)
                    .or_insert_with(|| (SiteStats::new(&text, time), ignored));
                row.1 = ignored;
                row.0.record(time);

                // 0x150a1b8 skips even the lazy configuration read. The range
                // check precedes the bit test, so large tags cannot wrap.
                if first && !ignored {
                    let tag = context.aws_name_tag();
                    if tag <= 18 && (0x4e221_u32 & (1 << tag)) != 0 {
                        self.selected
                            .entry(site)
                            .or_insert_with(|| SiteStats::new(&text, time))
                            .record(time);
                    }
                }
                rendered = Some((text, full));
                ignored
            });
        let Some((text, full)) = rendered else {
            return Outcome::NoDelivery;
        };
        match decision {
            RepeatDecision::Suppress | RepeatDecision::Ignored => Outcome::NoDelivery,
            RepeatDecision::Drain(n) => {
                let detail = LimitedDisplay(format_args!(
                    "{text} (not alerting because alerted recently)"
                ));
                context.report(format_args!("{detail}"), Some(n));
                Outcome::NoDelivery
            }
            RepeatDecision::Proceed if settings.crash_on_crit => {
                Outcome::CrashAfter(Duration::from_secs(5))
            }
            RepeatDecision::Proceed if !settings.is_production => Outcome::NoDelivery,
            RepeatDecision::Proceed => {
                let detail = LimitedDisplay(format_args!("Alerting if slack configured: {text} "));
                context.report(format_args!("{detail}"), None);
                // Match was against the previous value. Even a successful
                // refresh cannot cancel this event or select another slot.
                context.reload_ignore_rules();
                match settings.destinations[usize::from(first || second)] {
                    None => Outcome::NoDelivery,
                    Some(value) => Outcome::Deliver {
                        destination: value.to_owned(),
                        text: full,
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturating_a_location_row_preserves_the_first_sample() {
        let first = NaiveDateTime::MIN;
        let mut row = SiteStats::new("initial", first);
        row.count = u64::MAX - 1;
        row.record(NaiveDateTime::MAX);
        row.record(first);
        assert_eq!(row.count, u64::MAX);
        assert_eq!(row.first_message, "initial");
        assert_eq!(row.first_time, first);
        assert_eq!(row.last_time, first);
    }
}
