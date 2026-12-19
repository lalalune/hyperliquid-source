//! MessagePack bytes of the Bridge2 `dvs` member (state +0x180) on node #115.
//!
//! Grounded in `research/work-items/RE-011-i3917-bridge-dvs-rmp`: the state serializer `0x44d2370`
//! writes the key `dvs` and calls `0x3c6f090` with state +0x180 (`0x44d2620`). The member is a
//! two-form map keyed by a 20-byte address: rows of a deque, or a B-tree (word 0 =
//! `0x8000000000000000`). Either form is written as one array of `[key, value]` pairs in iteration
//! order (deque order, or key order for the tree), through `0x4193a90`. The key is the address as
//! `0x` and 40 lowercase hex digits. The value has three fields visited as `ms`, `nv`, `ne` (see
//! RE-009-i3929-integration-leaves-dvs-field-writer); each is left out when empty, and the header
//! counts the fields kept, in the compact (array) mode as well.

use crate::dvp::time_text;
use crate::eth_event::{encode_0x_hex, put_array_len, put_str, put_uint};
use crate::small_map::SmallMap;
use crate::BridgeTime;

/// One `dvs` value (32 bytes in #115: `nv` +0, `ne` +8, `ms` +16; a zero date word means no time).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvsValue {
    pub nv: u64,
    pub ne: u64,
    pub ms: Option<BridgeTime>,
}

/// Append the `dvs` value as `0x3c6f090` writes it (`named` is the serializer's struct-map flag).
/// `None` when a time has no text (see [`time_text`]); `out` is then left unchanged.
pub fn encode_dvs_msgpack(map: &SmallMap<[u8; 20], DvsValue>, named: bool, out: &mut Vec<u8>) -> Option<()> {
    let mut bytes = Vec::with_capacity(5 + map.len() * 96);
    put_array_len(&mut bytes, u32::try_from(map.len()).ok()?);
    for (key, value) in map.iter() {
        bytes.push(0x92);
        put_str(&mut bytes, encode_0x_hex(key).as_bytes());
        let time = match &value.ms {
            Some(time) => Some(time_text(time)?),
            None => None,
        };
        let kept = usize::from(time.is_some()) + usize::from(value.nv != 0) + usize::from(value.ne != 0);
        bytes.push(if named { 0x80 } else { 0x90 } | kept as u8);
        if let Some(text) = time {
            if named {
                put_str(&mut bytes, b"ms");
            }
            put_str(&mut bytes, text.as_bytes());
        }
        for (name, field) in [(b"nv", value.nv), (b"ne", value.ne)] {
            if field != 0 {
                if named {
                    put_str(&mut bytes, name);
                }
                put_uint(&mut bytes, field);
            }
        }
    }
    out.extend_from_slice(&bytes);
    Some(())
}
