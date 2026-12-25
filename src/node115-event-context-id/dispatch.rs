//! #115 paired joins through the first downstream dispatch.
//! Addresses are opaque machine words. No target memory is dereferenced.
use crate::paired::{record_context, PairedState};

#[derive(Debug, PartialEq)]
pub struct Dispatch {
    pub receiver: u64,
    pub context: [u8; 33],
    pub companion: bool,
}

#[derive(Debug, PartialEq)]
pub struct OutsideTable {
    pub index: u64,
    pub length: u64,
}

pub enum Route {
    Inline { state_address: u64 },
    Indexed { key: u64 },
}

/// The caller copies the two payload lanes even when the tag is clear.
/// Supply the previous lane bytes explicitly. They have no defined meaning
/// when absent. The indexed route assumes normal return from 0x44e0810.
pub fn dispatch(
    record: &[u8; 0x60],
    state: PairedState<'_>,
    route: Route,
    previous: [u8; 32],
) -> Result<Dispatch, OutsideTable> {
    let (companion, identifier) = record_context(record, state);
    let receiver = match route {
        Route::Inline { state_address } => state_address.wrapping_add(0x80),
        Route::Indexed { key } => {
            let table = match state {
                PairedState::ModeB9a(s) => &s[0x7c8..0x7d8],
                PairedState::Mode170a(s) => &s[0x1338..0x1348],
            };
            let index = key / 10_000;
            let length = u64::from_le_bytes(table[8..].try_into().unwrap());
            if index >= length {
                return Err(OutsideTable { index, length });
            }
            let base = u64::from_le_bytes(table[..8].try_into().unwrap());
            base.wrapping_add(index * 0x510)
        }
    };
    let mut context = [0; 33];
    context[0] = identifier.is_some() as u8;
    context[1..].copy_from_slice(&identifier.unwrap_or(previous));
    Ok(Dispatch {
        receiver,
        context,
        companion,
    })
}
