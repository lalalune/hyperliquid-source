//! Approval after caller resolution and both shared admission checks.
use super::{
    Address, Allowance, Moment,
    tracker::{blocked, check_deadline, words, write_approved},
};
use node115_nonce_key_decode::sequence::pending::{main_agent::MainAgent, main_map::Tracker};

fn add_days(now: Moment, days: i32) -> Moment {
    let (date, seconds, nanos) = now.parts();
    Moment::new(date + days, seconds, nanos % 1_000_000_000).unwrap_or(Moment::MAX)
}

fn parse(raw: &str, now: Moment) -> Result<(Option<&str>, Option<Moment>), u16> {
    if raw.len() > 100 {
        return Err(0x158);
    }
    if raw.is_empty() {
        return Ok((None, Some(add_days(add_days(now, 7), 7))));
    }
    if let Some(prefix) = raw.trim_end().strip_suffix("valid_forever")
        && (prefix.is_empty() || prefix.ends_with(char::is_whitespace))
    {
        let name = prefix.trim();
        return Ok(((!name.is_empty()).then_some(name), None));
    }
    if raw.contains("valid_forever") {
        return Err(0x57);
    }
    let Some((prefix, digits)) = raw.split_once("valid_until") else {
        return Ok((Some(raw), Some(add_days(now, 90))));
    };
    let ms = digits.trim().parse::<u64>().map_err(|_| 0x57u16)?;
    let day = i32::try_from(719_163 + ms / 86_400_000).map_err(|_| 0x89u16)?;
    let stamp = Moment::new(
        day,
        (ms / 1000 % 86400) as u32,
        (ms % 1000) as u32 * 1_000_000,
    )
    .ok_or(0x89u16)?;
    let name = prefix.trim();
    Ok(((!name.is_empty()).then_some(name), Some(stamp)))
}

/// The account flag is the result of looking up the proposed key in
/// the DEX and spot indexes. A zero key bypasses both lookups.
pub struct Approval<'a> {
    pub owner: Address,
    pub key: Address,
    pub raw_name: Option<&'a str>,
    pub has_account: bool,
    pub now: Moment,
}

impl<'a> Approval<'a> {
    /// Return the writer arguments before writer-specific checks.
    pub fn prepare(&self, tracker: &Tracker) -> Result<(Option<&'a str>, MainAgent), u16> {
        let (name, deadline) = parse(self.raw_name.unwrap_or_default(), self.now)?;
        if self.key != [0; 20] && self.has_account {
            return Err(0x55);
        }
        let next = MainAgent {
            address: self.key,
            valid_until: deadline.map(words),
        };
        check_deadline(&next, self.now)?;
        if blocked(tracker, self.owner) {
            return Err(0x173);
        }
        Ok((name, next))
    }

    pub fn apply(&self, tracker: &mut Tracker, allowance: Allowance) -> (u16, Option<u64>) {
        match self.prepare(tracker) {
            Err(status) => (status, None),
            Ok((name, next)) => write_approved(
                tracker,
                self.owner,
                name.map(Into::into),
                next,
                self.now,
                allowance,
            ),
        }
    }
}

pub mod accounts;
