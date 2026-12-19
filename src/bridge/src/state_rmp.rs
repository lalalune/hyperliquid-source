//! MessagePack bytes of the whole Bridge2 state, as the #115 serializer `0x44d2370` writes them.
//!
//! Grounded in `research/work-items/RE-011-i3917-bridge-state-rmp`, which runs `0x44d2370` on the
//! target bytes. The state is one map (`0x8f`, struct-map mode) or array (`0x9f`) of 15 members in
//! the order of [`crate::serialize::StateField`]. The members the crate does not encode element by
//! element yet are the vote maps (`i`) of the five trackers and the two finished maps; the encoder
//! refuses a state where any of them holds rows.

use crate::dvp::{encode_dvp_msgpack, time_text};
use crate::dvs::encode_dvs_msgpack;
use crate::eth_event::{put_str, put_uint};
use crate::Bridge2State;

/// The member `r` (state +0). Tag word 1 is `C` (`0x44f9c12`); any other tag is the unit variant
/// `B`, written as the string `"b"`. `C` is written as a one-entry map `{"c": {i, a}}` with `i` at
/// +8 and `a` at +0x10. What the member means, and which variant a new state holds, are not known.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StateR {
    #[default]
    B,
    C { i: u64, a: u64 },
}

/// `0x4199450`: the marker `0xcb` and the eight bytes of the value in big-endian order, for every
/// value (no narrowing to `f32`; NaN payloads and the sign of zero are kept).
pub fn put_f64(out: &mut Vec<u8>, value: f64) {
    out.push(0xcb);
    out.extend_from_slice(&value.to_bits().to_be_bytes());
}

fn key(out: &mut Vec<u8>, named: bool, name: &str) {
    if named {
        put_str(out, name.as_bytes());
    }
}

/// Tracker struct (`name`, `hsc`, `i`) with an empty vote map. `hsc` is the pair `q`, `i` of the
/// deposit tracker (`0x420ccf0`) and a unit struct (an empty array) in the other four.
fn tracker(out: &mut Vec<u8>, named: bool, name: &str, hsc: Option<(f64, f64)>) {
    out.push(if named { 0x83 } else { 0x93 });
    key(out, named, "name");
    put_str(out, name.as_bytes());
    key(out, named, "hsc");
    match hsc {
        Some((q, i)) => {
            out.push(if named { 0x82 } else { 0x92 });
            key(out, named, "q");
            put_f64(out, q);
            key(out, named, "i");
            put_f64(out, i);
        }
        None => out.push(0x90),
    }
    key(out, named, "i");
    out.push(0x90);
}

/// Encode `state` as `0x44d2370` does (`named` is the serializer's struct-map flag). `None` when a
/// tracker vote map or a finished map has rows (not modelled here), or a time has no text.
pub fn encode_bridge2_msgpack(state: &Bridge2State, named: bool) -> Option<Vec<u8>> {
    let votes = &state.eth_id_to_deposit_votes;
    if !votes.entries.is_empty()
        || !state.finished_deposits_data.is_empty()
        || !state.pending_withdrawals.is_empty()
        || !state.withdrawal_signatures.is_empty()
        || !state.withdrawal_finalized_votes.is_empty()
        || !state.finished_withdrawal_to_time.is_empty()
        || !state.validator_set_signatures.is_empty()
        || !state.validator_set_finalized_votes.is_empty()
    {
        return None;
    }
    let names = &state.tracker_names;
    let mut out = Vec::with_capacity(512);
    out.push(if named { 0x8f } else { 0x9f });
    key(&mut out, named, "eth_id_to_deposit_votes");
    tracker(&mut out, named, &names[0], Some((votes.member_fraction, votes.hsc_i)));
    key(&mut out, named, "finished_deposits_data");
    out.push(0x90);
    key(&mut out, named, "dvp");
    encode_dvp_msgpack(&state.dvp, named, &mut out)?;
    key(&mut out, named, "dvpd");
    put_f64(&mut out, state.dvpd);
    key(&mut out, named, "dvs");
    encode_dvs_msgpack(&state.dvs, named, &mut out)?;
    key(&mut out, named, "lfd");
    match &state.lfd {
        Some(time) => put_str(&mut out, time_text(time)?.as_bytes()),
        None => out.push(0xc0),
    }
    key(&mut out, named, "withdrawal_signatures");
    tracker(&mut out, named, &names[1], None);
    key(&mut out, named, "withdrawal_finalized_votes");
    tracker(&mut out, named, &names[2], None);
    key(&mut out, named, "finished_withdrawal_to_time");
    out.push(0x90);
    key(&mut out, named, "validator_set_signatures");
    tracker(&mut out, named, &names[3], None);
    key(&mut out, named, "validator_set_finalized_votes");
    tracker(&mut out, named, &names[4], None);
    key(&mut out, named, "bal");
    put_uint(&mut out, state.bal);
    key(&mut out, named, "last_pruned_deposit_block_number");
    put_uint(&mut out, state.last_pruned_deposit_block_number);
    key(&mut out, named, "oaw");
    out.push(if state.oaw { 0xc3 } else { 0xc2 });
    key(&mut out, named, "r");
    match state.r {
        StateR::B => put_str(&mut out, b"b"),
        StateR::C { i, a } => {
            out.push(0x81);
            put_str(&mut out, b"c");
            out.push(if named { 0x82 } else { 0x92 });
            key(&mut out, named, "i");
            put_uint(&mut out, i);
            key(&mut out, named, "a");
            put_uint(&mut out, a);
        }
    }
    Some(out)
}
