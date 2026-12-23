//! #115 disabled and owned-vector paths at 0x51fbe10, 0x51fc5d0,
//! 0x51fc750 and 0x51ca4e0. No raw target pointers or native padding.
#[path = "ledger_append.rs"]
mod ledger_append;
#[path = "ledger_record.rs"]
mod ledger_record;

pub use ledger_append::Entry;
pub use ledger_record::{Capture, Outcome};

/// None represents the disabled recorder. Some requires a valid vector.
/// The first UTC sample is observable even on the token error path, but
/// append stores the context time. Unwritten bytes use the supplied fill.
/// MissingToken reports the bounds failure without unwinding.
pub fn capture(
    recorder: Option<&mut Vec<Entry>>,
    input: Capture<'_>,
    context: &[u8; 108],
    tokens: &[[u8; 344]],
    sample: impl FnOnce() -> [u8; 12],
    fill: u8,
) -> Outcome {
    let Some(items) = recorder else {
        return Outcome::Disabled;
    };
    let _first = sample();
    let mut record = Entry([fill; 248]);
    let result = ledger_record::write_record(0, input, context, tokens, &mut record.0);
    if result == Outcome::Sent {
        ledger_append::append(items, record);
    }
    result
}
