//! Bytewise SST index-key shortening, recovered from node #115 RocksDB code.
//! These operate on user keys, not internal keys containing sequence trailers.
//! Vec ownership is an authored API; no C++ string/allocator ABI is implied.

/// #115 0x61bd990: increment the first non-ff byte and discard its suffix.
pub fn short_successor(key: &mut Vec<u8>) {
    if let Some(at) = key.iter().position(|&byte| byte != u8::MAX) {
        key[at] += 1;
        key.truncate(at + 1);
    }
}

/// #115 0x61bd9e0: shorten a forward bytewise separator without reaching limit.
/// Common-prefix and incorrectly ordered inputs remain unchanged. When an
/// increment at the first mismatch would equal limit, try the remaining key.
pub fn shortest_separator(key: &mut Vec<u8>, limit: &[u8]) {
    let Some(at) = key.iter().zip(limit).position(|(a, b)| a != b) else {
        return;
    };
    if key[at] >= limit[at] {
        return;
    }
    if at + 1 < limit.len() || u16::from(key[at]) + 1 < u16::from(limit[at]) {
        key[at] += 1;
        key.truncate(at + 1);
        return;
    }
    if let Some(tail) = key[at + 1..].iter().position(|&byte| byte != u8::MAX) {
        let selected = at + 1 + tail;
        key[selected] += 1;
        key.truncate(selected + 1);
    }
}

/// #115 0x61bdab0: reverse-bytewise separator truncates after a greater byte.
/// It never changes a byte and leaves prefix-related inputs unchanged.
pub fn reverse_shortest_separator(key: &mut Vec<u8>, limit: &[u8]) {
    if let Some(at) = key.iter().zip(limit).position(|(a, b)| a != b) {
        if key[at] > limit[at] {
            key.truncate(at + 1);
        }
    }
}
