//! MIT. Static model for node #115 0x44b7020. The error carrier layout follows
//! RE-010-node115-approve-agent-entry. Only selected tags are known.
use chrono::NaiveDateTime as Time;
extern crate side_base;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    BadName = 0x57,
    BadMillis = 0x89,
    Json(Box<usize>) = 0xc2,
    TooLong = 0x158,
    Invalid(&'static str) = 0x191,
    Other([u128; 6]) = 417,
}
type Parsed = Result<(Option<String>, Option<Time>), ActionError>;
unsafe extern "Rust" {
    fn from_millis(ms: u64) -> Result<Time, ActionError>;
}
#[inline(never)]
fn trimmed(s: &str) -> Option<String> {
    let value = s.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}
#[inline(always)]
fn inline_trim(s: &str) -> Option<String> {
    let value = s.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}
#[unsafe(no_mangle)]
pub fn parse(name: &str, now: &Time) -> Parsed {
    use ActionError::BadName;
    if name.is_empty() {
        return Err(BadName);
    }
    if let Some(prefix) = name.trim_end().strip_suffix("valid_forever") {
        if prefix.is_empty() || prefix.ends_with(char::is_whitespace) {
            return Ok((inline_trim(prefix), None));
        }
    }
    if name.contains("valid_forever") {
        return Err(BadName);
    }
    let parts = name.splitn(3, "valid_until").collect::<Vec<_>>();
    let parsed = match parts.as_slice() {
        [s] => (
            Some((*s).to_owned()),
            Some(support::add_seconds(now, 7_776_000.)),
        ),
        [s, end] => {
            let ms = end.trim().parse::<u64>().map_err(|_| BadName)?;
            // SAFETY: only a link-time ABI declaration. The external conversion is
            // required to accept every u64 and return a valid modeled Result.
            let time = unsafe { from_millis(ms) }?;
            (trimmed(s), Some(time))
        }
        _ => return Err(BadName),
    };
    Ok(parsed)
}

#[unsafe(no_mangle)]
pub fn anchors<'a>(s: &'a str, k: &str, _n: usize) -> (bool, &'a str, &'a str) {
    (s.contains(k), s.trim_end(), s.trim())
}
#[unsafe(no_mangle)]
pub fn another(s: &str) -> Vec<&str> {
    s.splitn(3, "valid_until").collect()
}
