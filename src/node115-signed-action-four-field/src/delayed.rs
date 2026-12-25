//! DelayedAction at 0x2755c50, restricted to supported nested records.
use super::{
    encode_body, encode_string_record, field_str, field_u64, hex_digit, string_record::address_hex,
    write_str, write_u64, ContainerMode, FourFieldAction,
};

fn write_array_len(out: &mut Vec<u8>, len: u32) {
    match len {
        0..=15 => out.push(0x90 | len as u8),
        16..=65535 => {
            out.push(0xdc);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(0xdd);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
}

// The two iterators have eleven key slots, then parent index and length.
// A null root suppresses both the height and total length loads in this adapter.
fn write_vault_set(
    out: &mut Vec<u8>,
    descriptor: &[u8],
    width: usize,
    base: u64,
    snapshot: &[u8],
) -> Option<()> {
    let word = |at: usize| {
        Some(u64::from_le_bytes(
            descriptor.get(at..at + 8)?.try_into().ok()?,
        ))
    };
    let root = word(0)?;
    if root == 0 {
        write_array_len(out, 0);
        return Some(());
    }
    let count = u32::try_from(word(16)?).ok()?;
    let height = word(8)?;
    // Each internal node has at least two children. Bound recursion even
    // for cyclic snapshots before following any edge.
    if height > u64::from(count.saturating_add(1).ilog2()) {
        return None;
    }
    write_array_len(out, count);
    let mut tree = VaultSet {
        width,
        base,
        snapshot,
        remaining: count,
    };
    tree.visit(out, root, height, None)?;
    (tree.remaining == 0).then_some(())
}

struct VaultSet<'a> {
    width: usize,
    base: u64,
    snapshot: &'a [u8],
    remaining: u32,
}

impl VaultSet<'_> {
    // 0x2387b20 and 0x23885b0 climb from an exhausted child to
    // its separator, then descend through the next edge. Emit that
    // same order recursively and validate the back-links on descent.
    fn visit(
        &mut self,
        out: &mut Vec<u8>,
        ptr: u64,
        height: u64,
        parent: Option<(u64, usize)>,
    ) -> Option<()> {
        let head = 12 + 11 * self.width;
        let offset = usize::try_from(ptr.checked_sub(self.base)?).ok()?;
        let bytes = self.snapshot.get(offset..)?;
        let node = bytes.get(..head)?;
        let count = usize::from(u16::from_le_bytes(node[head - 2..].try_into().ok()?));
        if count > 11 || (count == 0 && (height != 0 || parent.is_some())) {
            return None;
        }
        let used = if height == 0 {
            head
        } else {
            head + 8 * (count + 1)
        };
        ptr.checked_add(used as u64)?;
        let bytes = bytes.get(..used)?;
        if let Some((ancestor, index)) = parent {
            if node[..8] != ancestor.to_le_bytes()
                || node[head - 4..head - 2] != (index as u16).to_le_bytes()
            {
                return None;
            }
        }
        self.remaining = self.remaining.checked_sub(count as u32)?;
        for i in 0..=count {
            if height != 0 {
                let edge = head + 8 * i;
                let child = u64::from_le_bytes(bytes[edge..edge + 8].try_into().ok()?);
                if child == 0 {
                    return None;
                }
                self.visit(out, child, height - 1, Some((ptr, i)))?;
            }
            if i < count {
                let start = 8 + self.width * i;
                let key = &node[start..start + self.width];
                if self.width == 20 {
                    write_str(out, &address_hex(key.try_into().ok()?));
                } else {
                    write_u64(out, u32::from_le_bytes(key.try_into().ok()?).into());
                }
            }
        }
        Some(())
    }
}

struct ProfileTree<'a> {
    base: u64,
    snapshot: &'a [u8],
}

impl ProfileTree<'_> {
    // 0x238cb30 stores links after all eleven keys. Its climb to a
    // separator and descent to the next leaf give in-order traversal.
    fn visit(
        &self,
        out: &mut Vec<u8>,
        ptr: u64,
        height: u64,
        parent: Option<(u64, u16)>,
        remaining: &mut u32,
    ) -> Option<()> {
        let offset = usize::try_from(ptr.checked_sub(self.base)?).ok()?;
        let bytes = self.snapshot.get(offset..)?;
        let node = bytes.get(..540)?;
        let count = u16::from_le_bytes(node[538..].try_into().ok()?);
        if count > 11 || (count == 0 && (height != 0 || parent.is_some())) {
            return None;
        }
        if let Some((ancestor, index)) = parent {
            if node[528..536] != ancestor.to_le_bytes() || node[536..538] != index.to_le_bytes() {
                return None;
            }
        }
        *remaining = remaining.checked_sub(u32::from(count))?;
        let used = if height == 0 {
            540
        } else {
            544 + 8 * (usize::from(count) + 1)
        };
        ptr.checked_add(used as u64)?;
        let bytes = bytes.get(..used)?;
        for i in 0..=count {
            if height != 0 {
                let edge = 544 + 8 * usize::from(i);
                let child = u64::from_le_bytes(bytes[edge..edge + 8].try_into().ok()?);
                if child == 0 {
                    return None;
                }
                self.visit(out, child, height - 1, Some((ptr, i)), remaining)?;
            }
            if i < count {
                let start = 48 * usize::from(i);
                write_profile(out, &node[start..start + 48])?;
            }
        }
        Some(())
    }
}

// 0x2699d20 formats a single string with the template at 0x447160.
fn write_profile(out: &mut Vec<u8>, profile: &[u8]) -> Option<()> {
    let number = u64::from_le_bytes(profile[..8].try_into().ok()?);
    let mut value = number.to_string().into_bytes();
    for address in profile[8..].chunks_exact(20) {
        value.push(b'-');
        value.extend_from_slice(&address_hex(address.try_into().ok()?));
    }
    write_str(out, &value);
    Some(())
}

fn cancel_batch(
    prefix: &[u8],
    mode: ContainerMode,
    record: &[u8],
    snapshot_base: u64,
    snapshot: &[u8],
) -> Option<Vec<u8>> {
    // Vec capacity is not consulted by 0x2271a40. The next byte after
    // the descriptor selects whether the trailing f field exists.
    let flag = *record.get(32)?;
    if flag > 1 {
        return None;
    }
    let count = u32::try_from(u64::from_le_bytes(record[24..32].try_into().ok()?)).ok()?;
    // 0x22784d0 advances by 20 for client IDs, with no tail padding.
    let client = record[0] == 0x8a;
    let stride = if client { 20 } else { 16 };
    let entries = if count == 0 {
        &[][..]
    } else {
        let ptr = u64::from_le_bytes(record[16..24].try_into().ok()?);
        let bytes = (count as usize).checked_mul(stride)?;
        ptr.checked_add(bytes as u64)?;
        let offset = usize::try_from(ptr.checked_sub(snapshot_base)?).ok()?;
        snapshot.get(offset..)?.get(..bytes)?
    };
    let map = mode == ContainerMode::Map;
    let pair = if map { 0x82 } else { 0x92 };
    let mut out = prefix.to_vec();
    out.push(pair + flag);
    field_str(
        &mut out,
        mode,
        "type",
        if client { b"cancelByCloid" } else { b"cancel" },
    );
    if map {
        write_str(&mut out, b"cancels");
    }
    write_array_len(&mut out, count);
    for item in entries.chunks_exact(stride) {
        out.push(pair);
        if client {
            let asset = u32::from_le_bytes(item[16..20].try_into().ok()?);
            field_u64(&mut out, mode, "asset", asset.into());
            // 0x25e2bf8 requests fixed-width hex in memory order.
            let mut id = [0; 34];
            id[..2].copy_from_slice(b"0x");
            for (pair, byte) in id[2..].chunks_exact_mut(2).zip(&item[..16]) {
                pair[0] = hex_digit(byte >> 4);
                pair[1] = hex_digit(byte & 15);
            }
            field_str(&mut out, mode, "cloid", &id);
        } else {
            let asset = u32::from_le_bytes(item[8..12].try_into().ok()?);
            field_u64(&mut out, mode, "a", asset.into());
            field_u64(
                &mut out,
                mode,
                "o",
                u64::from_le_bytes(item[..8].try_into().ok()?),
            );
        }
    }
    if flag != 0 {
        if map {
            write_str(&mut out, b"f");
        }
        out.push(0xc3);
    }
    Some(out)
}

// 0x22781fb tests human readability independently of named fields.
fn write_bytes(out: &mut Vec<u8>, data: &[u8], human: bool) -> Option<()> {
    if human {
        let length = data.len().checked_mul(2)?.checked_add(2)?;
        u32::try_from(length).ok()?;
        let mut text = Vec::with_capacity(length);
        text.extend_from_slice(b"0x");
        for &byte in data {
            text.extend_from_slice(&[hex_digit(byte >> 4), hex_digit(byte & 15)]);
        }
        write_str(out, &text);
    } else {
        match u32::try_from(data.len()).ok()? {
            n @ 0..=255 => out.extend_from_slice(&[0xc4, n as u8]),
            n @ 256..=65535 => {
                out.push(0xc5);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0xc6);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
        out.extend_from_slice(data);
    }
    Some(())
}

/// Serialize one supported native action, preserving the caller's output prefix.
/// The full tag word is required. Only initialized fields need to be supplied.
/// Byte payloads use binary mode.
/// Snapshot bounds and selector checks are adapter policy.
pub fn encode_action_record(
    prefix: &[u8],
    mode: ContainerMode,
    record: &[u8],
    snapshot_base: u64,
    snapshot: &[u8],
) -> Option<Vec<u8>> {
    action_with_format(prefix, mode, false, record, snapshot_base, snapshot)
}

fn action_with_format(
    prefix: &[u8],
    mode: ContainerMode,
    human: bool,
    record: &[u8],
    snapshot_base: u64,
    snapshot: &[u8],
) -> Option<Vec<u8>> {
    let word = |at: usize| Some(u64::from_le_bytes(record.get(at..at + 8)?.try_into().ok()?));
    let tag = word(0)?;
    let name: &[u8] = match tag {
        0x86 => b"noop",
        0x89 | 0x8a => return cancel_batch(prefix, mode, record, snapshot_base, snapshot),
        0x8b => b"claimRewards",
        0x8e | 0xd1 => {
            let span = |at: usize| {
                let length = u32::try_from(word(at + 16)?).ok()?;
                if length == 0 {
                    return Some(&[][..]);
                }
                let ptr = word(at + 8)?;
                ptr.checked_add(length.into())?;
                let offset = usize::try_from(ptr.checked_sub(snapshot_base)?).ok()?;
                snapshot.get(offset..)?.get(..length as usize)
            };
            let mut out = prefix.to_vec();
            let map = mode == ContainerMode::Map;
            let send = tag == 0xd1;
            let fields = if send { 12 } else { 2 };
            out.push(if map { 0x80 } else { 0x90 } | fields);
            if send {
                // 0x240f270 reads the chain and encoding from adjacent bytes
                // after the destination id. The data descriptor precedes the U256.
                let chain = super::HyperliquidChain::from_byte(*record.get(189)?)?;
                let encoding: &[u8] = match *record.get(188)? {
                    0 => b"hex",
                    1 => b"base58",
                    _ => return None,
                };
                let destination = u32::from_le_bytes(record.get(184..188)?.try_into().ok()?);
                field_str(&mut out, mode, "type", b"sendToEvmWithData");
                field_str(
                    &mut out,
                    mode,
                    "signatureChainId",
                    &super::u256_hex(record[136..168].try_into().ok()?),
                );
                field_str(
                    &mut out,
                    mode,
                    "hyperliquidChain",
                    chain.as_str().as_bytes(),
                );
                field_str(&mut out, mode, "token", span(8)?);
                field_str(&mut out, mode, "amount", span(32)?);
                field_str(&mut out, mode, "sourceDex", span(56)?);
                field_str(&mut out, mode, "destinationRecipient", span(80)?);
                field_str(&mut out, mode, "addressEncoding", encoding);
                field_u64(&mut out, mode, "destinationChainId", destination.into());
                field_u64(&mut out, mode, "gasLimit", word(168)?);
            } else {
                field_str(&mut out, mode, "type", b"evmRawTx");
            }
            if map {
                write_str(&mut out, b"data");
            }
            write_bytes(&mut out, span(if send { 104 } else { 8 })?, human)?;
            if send {
                field_u64(&mut out, mode, "nonce", word(176)?);
            }
            return Some(out);
        }
        0x93 => {
            let map = mode == ContainerMode::Map;
            let mut out = prefix.to_vec();
            out.push(if map { 0x83 } else { 0x93 });
            field_str(&mut out, mode, "type", b"NetChildVaultPositionsAction");
            for (at, width, name) in [(8, 20, "childVaultAddresses"), (32, 4, "assets")] {
                if map {
                    write_str(&mut out, name.as_bytes());
                }
                write_vault_set(&mut out, record.get(at..)?, width, snapshot_base, snapshot)?;
            }
            return Some(out);
        }
        0x98 => b"scheduleCancel",
        0xa2 => {
            // 0x26125a0 flattens the external variant into a two-entry map.
            // The requested container mode applies only to its payload.
            let opt_out = match record.get(8)? {
                0 => 0xc2,
                1 => 0xc3,
                _ => return None,
            };
            let mut out = prefix.to_vec();
            out.push(0x82);
            field_str(&mut out, ContainerMode::Map, "type", b"spotUser");
            write_str(&mut out, b"toggleSpotDusting");
            if mode == ContainerMode::Map {
                out.push(0x81);
                write_str(&mut out, b"optOut");
            } else {
                out.push(0x91);
            }
            out.push(opt_out);
            return Some(out);
        }
        0xa4 | 0xb4 => {
            // 0x23cbaa0 passes a tree to 0x220b550 before writing the epoch.
            let signed = tag == 0xa4;
            let name: &[u8] = if signed {
                b"SignValidatorSetUpdateAction"
            } else {
                b"VoteEthFinalizedValidatorSetUpdateAction"
            };
            let map = mode == ContainerMode::Map;
            let mut out = prefix.to_vec();
            let fields = if signed { 3 } else { 2 };
            out.push(if map { 0x80 } else { 0x90 } | fields);
            field_str(&mut out, mode, "type", name);
            if map {
                write_str(&mut out, b"validatorSet");
                out.push(0x82);
                write_str(&mut out, b"profiles");
            } else {
                out.push(0x92);
            }
            let root = word(8)?;
            let count = word(24)?;
            if root == 0 {
                if count != 0 {
                    return None;
                }
                write_array_len(&mut out, 0);
            } else {
                let height = word(16)?;
                let mut remaining = u32::try_from(count).ok()?;
                // At least one separator per internal node and two children.
                if height > (count + 1).ilog2() as u64 {
                    return None;
                }
                write_array_len(&mut out, remaining);
                let tree = ProfileTree {
                    base: snapshot_base,
                    snapshot,
                };
                tree.visit(&mut out, root, height, None, &mut remaining)?;
                if remaining != 0 {
                    return None;
                }
            }
            field_u64(&mut out, mode, "epoch", word(32)?);
            if signed {
                // 0x29ad085 advances past the set to the 65-byte signature.
                let signature = record.get(40..105)?;
                if map {
                    write_str(&mut out, b"signature");
                }
                out.push(if map { 0x83 } else { 0x93 });
                for (key, part) in [("r", &signature[..32]), ("s", &signature[32..64])] {
                    let value = super::u256_hex(part.try_into().ok()?);
                    field_str(&mut out, mode, key, &value);
                }
                field_u64(&mut out, mode, "v", signature[64].into());
            }
            return Some(out);
        }
        0xa9 => {
            // 0x29ab270 emits the trailing asset before the leading TWAP id.
            let asset = u32::from_le_bytes(record.get(16..20)?.try_into().ok()?);
            let mut out = prefix.to_vec();
            out.push(if mode == ContainerMode::Map {
                0x83
            } else {
                0x93
            });
            field_str(&mut out, mode, "type", b"twapCancel");
            field_u64(&mut out, mode, "a", asset.into());
            field_u64(&mut out, mode, "t", word(8)?);
            return Some(out);
        }
        0xbf | 0xc0 => {
            // The address follows one or two u64s in memory, but leads on wire.
            let (name, key, at, fields) = if tag == 0xbf {
                ("SystemSpotSendAction", "destination", 24, 4)
            } else {
                ("deployerSendToEvmForFrozenUser", "frozenUser", 16, 3)
            };
            let address = address_hex(record.get(at..at + 20)?.try_into().ok()?);
            let mut out = prefix.to_vec();
            out.push(
                if mode == ContainerMode::Map {
                    0x80
                } else {
                    0x90
                } | fields,
            );
            field_str(&mut out, mode, "type", name.as_bytes());
            field_str(&mut out, mode, key, &address);
            field_u64(&mut out, mode, "token", word(8)?);
            if tag == 0xbf {
                field_u64(&mut out, mode, "wei", word(16)?);
            }
            return Some(out);
        }
        0xc6 => b"reassessFees",
        0xc8 => {
            // 0x291876d counts the optional destination, whose data
            // begins immediately after its selector at body offset 9.
            let present = *record.get(16)?;
            if present > 1 {
                return None;
            }
            let mut out = prefix.to_vec();
            out.push(
                if mode == ContainerMode::Map {
                    0x82
                } else {
                    0x92
                } + present,
            );
            field_str(&mut out, mode, "type", b"reserveRequestWeight");
            field_u64(&mut out, mode, "weight", word(8)?);
            if present == 1 {
                let address = address_hex(record.get(17..37)?.try_into().ok()?);
                field_str(&mut out, mode, "destination", &address);
            }
            return Some(out);
        }
        0xce => b"agentEnableDexAbstraction",
        0xe1 => {
            // 0x29aa7fe reads just the wei word, unlike cDeposit (0xc4).
            let mut out = prefix.to_vec();
            out.push(if mode == ContainerMode::Map {
                0x82
            } else {
                0x92
            });
            field_str(&mut out, mode, "type", b"cDeposit2");
            field_u64(&mut out, mode, "wei", word(8)?);
            return Some(out);
        }
        _ => {
            return match FourFieldAction::from_record(record) {
                Some(action) => Some(encode_body(prefix, mode, action)),
                None => encode_string_record(prefix, mode, record, snapshot_base, snapshot),
            }
        }
    };
    // 0x290b200 omits the entire time field for None.
    let time = if tag == 0x98 {
        match word(8)? {
            0 => None,
            1 => Some(word(16)?),
            _ => return None,
        }
    } else {
        None
    };
    // Only the three unit variants share the unconditional map at 0x2610920.
    let map = mode == ContainerMode::Map || matches!(tag, 0x86 | 0x8b | 0xce);
    let mut out = prefix.to_vec();
    out.push(if map { 0x81 } else { 0x91 } + u8::from(time.is_some()));
    if map {
        write_str(&mut out, b"type");
    }
    write_str(&mut out, name);
    if let Some(value) = time {
        field_u64(&mut out, mode, "time", value);
    }
    Some(out)
}

/// Serialize a native delayed record with pointers resolved against a snapshot.
/// The Evm broadcaster needs 326 initialized bytes, Broadcaster needs 314.
/// Invalid selectors and unsupported inner actions return None.
pub fn encode_delayed_record(
    mode: ContainerMode,
    human_readable: bool,
    record: &[u8],
    snapshot_base: u64,
    snapshot: &[u8],
) -> Option<Vec<u8>> {
    let actor = *record.get(0x125)?;
    let front = record[0x124];
    let word = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().unwrap());
    // Both writers compare a dword. Bytes 4..8 are padding.
    let present = u32::from_le_bytes(record[..4].try_into().ok()?);
    if present > 1 || front > 1 || actor > 1 {
        return None;
    }
    let data = record.get(0x126..if actor == 0 { 326 } else { 314 })?;
    let map = mode == ContainerMode::Map;
    let mut out = vec![if map { 0x86 } else { 0x96 }];
    field_str(
        &mut out,
        mode,
        "user",
        &address_hex(record[0x110..0x124].try_into().ok()?),
    );
    if map {
        write_str(&mut out, b"action");
    }
    let inner = &record[0x10..0x100];
    out = action_with_format(&out, mode, human_readable, inner, snapshot_base, snapshot)?;
    if map {
        write_str(&mut out, b"id");
    }
    out.push(if map { 0x82 } else { 0x92 });
    field_u64(&mut out, mode, "height", word(0x100));
    field_u64(&mut out, mode, "tx_index", word(0x108));
    if map {
        write_str(&mut out, b"is_frontend");
    }
    out.push(0xc2 | front);
    if map {
        write_str(&mut out, b"expires_after");
    }
    if present == 1 {
        write_u64(&mut out, word(8));
    } else {
        out.push(0xc0);
    }
    if map {
        write_str(&mut out, b"broadcaster");
    }
    // The enum keeps its single-entry map even in tuple mode.
    out.push(0x81);
    if actor == 1 {
        write_str(&mut out, b"Broadcaster");
        write_str(&mut out, &address_hex(data.try_into().ok()?));
    } else {
        write_str(&mut out, b"Evm");
        write_bytes(&mut out, data, human_readable)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_separator_and_child_links() {
        let mut record = [0u8; 40];
        record[0] = 0xb4;
        record[8] = 8;
        record[16] = 1;
        record[24] = 3;
        let mut pool = vec![0; 1820];
        for (i, n) in [2, 1, 3].into_iter().enumerate() {
            pool[i * 640] = n;
            pool[i * 640 + 538] = 1;
        }
        for i in 0..2 {
            let at = 544 + i * 8;
            let offset = (i + 1) * 640;
            pool[at..at + 8].copy_from_slice(&(8 + offset as u64).to_le_bytes());
            pool[offset + 528] = 8;
            pool[offset + 536] = i as u8;
        }
        let encode =
            |pool: &[u8]| encode_action_record(b"", ContainerMode::Array, &record, 8, pool);
        let bytes = encode(&pool).unwrap();
        let keys: Vec<_> = bytes
            .windows(4)
            .filter(|w| w[..2] == [0xd9, 87] && w[3] == b'-')
            .map(|w| w[2])
            .collect();
        assert_eq!(keys, b"123");
        assert!(encode(&pool[..1819]).is_none());
        for at in [544, 552, 640 + 528, 1280 + 536, 1280 + 538] {
            let mut bad = pool.clone();
            bad[at] ^= 1;
            assert!(encode(&bad).is_none());
        }
    }

    #[test]
    fn profile_climbs_two_levels_and_resumes_at_the_next_subtree() {
        // validator-profile-multilevel: 2 root keys, 3 * 5 branch keys,
        // 18 * 5 leaf keys. Each separator is itself a profile.
        let mut record = [0u8; 40];
        record[0] = 0xb4;
        record[8] = 8;
        record[16] = 2;
        record[24] = 107;
        let mut pool = vec![0; 22 * 640];
        for slot in 0..22 {
            let count = if slot == 0 { 2 } else { 5 };
            let node = &mut pool[slot * 640..][..640];
            node[538] = count as u8;
            for i in 0..count {
                node[48 * i] = match slot {
                    0 => 36 * (i + 1),
                    1..=3 => 36 * (slot - 1) + 6 * (i + 1),
                    _ => 6 * (slot - 4) + i + 1,
                } as u8;
            }
        }
        for child in 1..22 {
            let (parent, index) = if child < 4 {
                (0, child - 1)
            } else {
                (1 + (child - 4) / 6, (child - 4) % 6)
            };
            let ptr = |slot: usize| (8 + 640 * slot as u64).to_le_bytes();
            let edge = parent * 640 + 544 + index * 8;
            pool[edge..edge + 8].copy_from_slice(&ptr(child));
            let link = child * 640 + 528;
            pool[link..link + 8].copy_from_slice(&ptr(parent));
            pool[link + 8] = index as u8;
        }
        let encode =
            |pool: &[u8]| encode_action_record(b"", ContainerMode::Array, &record, 8, pool);
        let bytes = encode(&pool).unwrap();
        let start = bytes
            .windows(4)
            .position(|w| w == [0x92, 0xdc, 0, 107])
            .unwrap();
        let mut tail = &bytes[start + 4..];
        for n in 1..=107 {
            let decimal = n.to_string();
            assert_eq!(tail[0], 0xd9);
            assert!(tail[2..].starts_with(format!("{decimal}-").as_bytes()));
            tail = &tail[2 + usize::from(tail[1])..];
        }
        assert_eq!(tail, [0]);
        for offset in [560, 2 * 640 + 536, 15 * 640 + 536, 16 * 640 + 528] {
            let mut damaged = pool.clone();
            damaged[offset] ^= 1;
            assert!(encode(&damaged).is_none());
        }
    }

    #[test]
    fn profile_full_root_uses_the_last_eight_bytes_for_child_eleven() {
        // validator-profile-full-root stores the leaves in reverse order.
        const ROOT: usize = 12 * 640;
        let ptr = |offset: usize| (8 + offset as u64).to_le_bytes();
        let mut record = [0; 40];
        record[0] = 0xb4;
        record[8..16].copy_from_slice(&ptr(ROOT));
        record[16] = 1;
        record[24] = 143;
        let mut pool = vec![0; ROOT + 640];
        pool[ROOT + 538] = 11;
        for i in 0..12 {
            let leaf = (11 - i) * 640;
            let edge = ROOT + 544 + i * 8;
            pool[edge..edge + 8].copy_from_slice(&ptr(leaf));
            pool[leaf + 528..leaf + 536].copy_from_slice(&ptr(ROOT));
            pool[leaf + 536] = i as u8;
            pool[leaf + 538] = 11;
            for j in 0..11 {
                pool[leaf + 48 * j] = (12 * i + j + 1) as u8;
            }
            if i < 11 {
                pool[ROOT + 48 * i] = (12 * i + 12) as u8;
            }
        }
        let encode =
            |pool: &[u8]| encode_action_record(b"", ContainerMode::Array, &record, 8, pool);
        let bytes = encode(&pool).unwrap();
        let mut suffix = vec![0x92, 0xdc, 0, 143];
        for n in 1..=143 {
            let entry = format!("{n}-0x{0:040x}-0x{0:040x}", 0);
            suffix.extend_from_slice(&[0xd9, entry.len() as u8]);
            suffix.extend_from_slice(entry.as_bytes());
        }
        suffix.push(0);
        assert!(bytes.ends_with(&suffix));
        assert!(encode(&pool[..ROOT + 639]).is_none());
        for offset in [ROOT + 538, ROOT + 632, 528, 536] {
            let mut bad = pool.clone();
            bad[offset] ^= 1;
            assert!(encode(&bad).is_none());
        }
    }

    #[test]
    fn profile_unsigned_decimal_groups() {
        // #115 formatter at 0x1689420 groups four digits below each quotient.
        for (number, prefix) in [
            (1000u64, &b"\xd9Z1000-"[..]),
            (10001, b"\xd9[10001-"),
            (10000000, b"\xd9^10000000-"),
            (u64::MAX, b"\xd9j18446744073709551615-"),
        ] {
            let mut key = [0; 48];
            key[..8].copy_from_slice(&number.to_le_bytes());
            let mut bytes = Vec::new();
            write_profile(&mut bytes, &key).unwrap();
            assert!(bytes.starts_with(prefix));
            assert_eq!(bytes.len(), usize::from(bytes[1]) + 2);
        }
    }

    #[test]
    fn finalized_profile_leaf_bounds_and_format() {
        let mut record = [0u8; 40];
        record[0] = 0xb4;
        record[8] = 8;
        record[24] = 1;
        let mut leaf = [0u8; 540];
        leaf[538] = 1;
        leaf[0] = 123;
        for (i, b) in leaf[8..48].iter_mut().enumerate() {
            *b = i as u8;
        }
        let encode =
            |pool: &[u8]| encode_action_record(b"", ContainerMode::Array, &record, 8, pool);
        assert!(encode(&leaf).unwrap().ends_with(b"\x92\x91\xd9Y123-0x000102030405060708090a0b0c0d0e0f10111213-0x1415161718191a1b1c1d1e1f2021222324252627\0"));
        assert!(encode(&leaf[..539]).is_none());
        leaf[538] = 12;
        assert!(encode(&leaf).is_none());
    }

    #[test]
    fn spot_and_frozen_addresses_end_at_different_offsets() {
        // Frozen tuple records 57 and 58 from delayed-action-wire/records.tsv.
        for (tag, len, expected) in [
            (0xbf, 44, &b"\x94\xb4SystemSpotSendAction\xd9\x2a0x0000000000000000000000000000000000000000\0\0"[..]),
            (0xc0, 36, &b"\x93\xbedeployerSendToEvmForFrozenUser\xd9\x2a0x0000000000000000000000000000000000000000\0"[..]),
        ] {
            let mut record = vec![0; len];
            record[0] = tag;
            let encode = |r: &[u8]| encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
            assert_eq!(encode(&record).as_deref(), Some(expected));
            assert_eq!(encode(&record[..len - 1]), None);
        }
    }

    #[test]
    fn asset_separator_follows_left_leaf_and_precedes_right_leaf() {
        let mut r = [0u8; 56];
        r[0] = 147;
        r[32] = 8;
        r[40] = 1;
        r[48] = 11;
        let mut pool = [0u8; 264];
        pool[8] = 6;
        pool[54] = 1;
        for (index, start) in [152, 208].into_iter().enumerate() {
            pool[56 + 8 * index] = 8 + start as u8;
            pool[start] = 8;
            pool[start + 52] = index as u8;
            pool[start + 54] = 5;
            for i in 0..5 {
                pool[start + 8 + 4 * i] = (1 + 6 * index + i) as u8;
            }
        }
        let encode = |pool: &[u8]| encode_action_record(&[], ContainerMode::Array, &r, 8, pool);
        assert_eq!(
            &encode(&pool).unwrap()[31..],
            &[0x9b, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        );
        pool[208 + 52] = 0;
        assert_eq!(encode(&pool), None);
        pool[208 + 52] = 1;
        pool[56] = 8;
        assert_eq!(encode(&pool), None);
    }

    #[test]
    fn vault_sets_distinguish_absent_roots_and_initialized_leaves() {
        let mut r = [0u8; 56];
        r[0] = 147;
        let encode =
            |r: &[u8], pool: &[u8]| encode_action_record(&[], ContainerMode::Array, r, 1, pool);
        let empty = b"\x93\xbcNetChildVaultPositionsAction\x90\x90";
        assert_eq!(encode(&r[..40], &[]).unwrap(), empty);
        r[32] = 1;
        let mut leaf = [0; 56];
        assert_eq!(encode(&r, &leaf).unwrap(), empty);
        leaf[54] = 1;
        assert_eq!(encode(&r, &leaf), None);
        r[48] = 1;
        leaf[8] = 128;
        assert_eq!(&encode(&r, &leaf).unwrap()[30..], b"\x90\x91\xcc\x80");
        leaf[54] = 12;
        r[48] = 12;
        assert_eq!(encode(&r, &leaf), None);
    }

    #[test]
    fn send_to_evm_data_precedes_nonce_in_tuple() {
        let mut r = [0u8; 190];
        r[0] = 0xd1;
        r[120] = 2;
        r[176] = 128;
        r[188] = 1;
        let encode = |record: &[u8]| {
            action_with_format(&[], ContainerMode::Array, true, record, 0, &[0, 175])
        };
        assert_eq!(encode(&r[..189]), None);
        assert_eq!(
            encode(&r).unwrap(),
            b"\x9c\xb1sendToEvmWithData\xa30x0\xa5Local\xa0\xa0\xa0\xa0\xa6base58\0\0\xa60x00af\xcc\x80"
        );
        r[188] = 2;
        assert_eq!(encode(&r), None);
    }

    #[test]
    fn raw_tx_length_and_format_are_independent_of_field_names() {
        let mut r = [0; 32];
        r[0] = 142;
        for (len, header) in [
            (255u64, &[0xc4, 255][..]),
            (256, &[0xc5, 1, 0]),
            (65535, &[0xc5, 255, 255]),
            (65536, &[0xc6, 0, 1, 0, 0]),
        ] {
            r[24..].copy_from_slice(&len.to_le_bytes());
            let pool = vec![0xaf; len as usize];
            let out = encode_action_record(&[], ContainerMode::Array, &r, 0, &pool).unwrap();
            assert_eq!(&out[10..out.len() - pool.len()], header);
            assert_eq!(&out[out.len() - pool.len()..], pool);
        }
        r[24..].copy_from_slice(&2u64.to_le_bytes());
        let out = action_with_format(&[], ContainerMode::Map, true, &r, 0, &[0, 175]).unwrap();
        assert_eq!(out, b"\x82\xa4type\xa8evmRawTx\xa4data\xa60x00af");
    }

    #[test]
    fn weight_destination_has_no_alignment_gap() {
        let mut r = [0u8; 37];
        r[0] = 200;
        let encode = |r: &[u8]| encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
        assert_eq!(encode(&r[..17]).unwrap(), b"\x92\xb4reserveRequestWeight\0");
        r[16] = 1;
        r[36] = 0xaf;
        assert_eq!(encode(&r[..36]), None);
        assert_eq!(
            encode(&r).unwrap(),
            b"\x93\xb4reserveRequestWeight\0\xd9\x2a0x00000000000000000000000000000000000000af"
        );
        r[16] = 2;
        assert_eq!(encode(&r), None);
    }

    #[test]
    fn client_id_preserves_zeroes_and_uses_the_last_four_bytes_for_asset() {
        let mut r = [0u8; 33];
        r[0] = 0x8a;
        r[24] = 1;
        r[32] = 1;
        let mut item = [0u8; 20];
        item[15] = 0xaf;
        item[16] = 7;
        let encode = |end| encode_action_record(&[], ContainerMode::Array, &r, 0, &item[..end]);
        assert_eq!(encode(19), None);
        assert_eq!(
            encode(20).unwrap(),
            b"\x93\xadcancelByCloid\x91\x92\x07\xd9\x220x000000000000000000000000000000af\xc3"
        );
    }

    #[test]
    fn cancellation_lengths_and_last_initialized_byte() {
        for (n, marker) in [
            (15, vec![0x9f]),
            (16, vec![0xdc, 0, 16]),
            (65535, vec![0xdc, 255, 255]),
            (65536, vec![0xdd, 0, 1, 0, 0]),
        ] {
            let mut out = vec![];
            write_array_len(&mut out, n);
            assert_eq!(out, marker);
        }
        let mut r = [0u8; 33];
        r[0] = 0x89;
        r[24] = 1;
        let encode =
            |end, pool: &[u8]| encode_action_record(&[], ContainerMode::Array, &r[..end], 0, pool);
        assert_eq!(encode(32, &[0; 16]), None);
        assert_eq!(encode(33, &[0; 15]), None);
        assert_eq!(encode(33, &[0; 16]).unwrap(), b"\x92\xa6cancel\x91\x92\0\0");
    }

    #[test]
    fn twap_cancel_uses_only_twenty_bytes_and_keeps_the_high_id_bits() {
        let mut r = [0xff; 24];
        r[..8].copy_from_slice(&0xa9u64.to_le_bytes());
        r[8..16].copy_from_slice(&(1u64 << 32).to_le_bytes());
        r[16..20].copy_from_slice(&128u32.to_le_bytes());
        let encode = |end| encode_action_record(&[1], ContainerMode::Map, &r[..end], 0, &[]);
        for end in 0..20 {
            assert!(encode(end).is_none());
        }
        assert_eq!(encode(20), encode(24));
        assert_eq!(
            encode(20).unwrap(),
            b"\x01\x83\xa4type\xaatwapCancel\xa1a\xcc\x80\xa1t\xcf\0\0\0\x01\0\0\0\0"
        );
    }

    #[test]
    fn broadcaster_selects_extent_and_expiry_ignores_padding() {
        let mut r = [0; 328];
        r[16] = 0xc3;
        let encode = |r: &[u8]| encode_delayed_record(ContainerMode::Array, false, r, 0, &[]);
        for (actor, end) in [(0, 326), (1, 314)] {
            r[293] = actor;
            for size in 0..end {
                assert_eq!(encode(&r[..size]), None);
            }
            for present in [0, 1] {
                r[0] = present;
                r[4..8].fill(0);
                let canonical = encode(&r).unwrap();
                r[4..8].fill(255);
                assert_eq!(encode(&r[..end]).unwrap(), canonical);
                r[1] = 1;
                assert!(encode(&r).is_none());
                r[1] = 0;
            }
        }
    }

    #[test]
    fn nested_send_asset_requires_its_own_snapshot() {
        let mut r = [0; 326];
        r[16] = 0xcb;
        r[16 + 16 + 4 * 24] = 42;
        r[16 + 24 + 4 * 24] = 3;
        let encode = |pool: &[u8]| encode_delayed_record(ContainerMode::Map, true, &r, 42, pool);
        assert!(encode(b"01").is_none());
        let out = encode(b"010").unwrap();
        let amount = b"\xa6amount\xa3010";
        assert!(out.windows(amount.len()).any(|w| w == amount));
    }

    #[test]
    fn unit_and_empty_struct_have_distinct_tuple_forms() {
        let body = |tag: u64| {
            encode_action_record(&[], ContainerMode::Array, &tag.to_le_bytes(), 0, &[]).unwrap()
        };
        assert_eq!(body(0x86), b"\x81\xa4type\xa4noop");
        assert_eq!(body(0xc6), b"\x91\xacreassessFees");
    }

    #[test]
    fn schedule_time_absent_and_zero() {
        let mut r = [0; 24];
        r[0] = 0x98;
        let encode = |data: &[u8]| encode_action_record(&[], ContainerMode::Array, data, 0, &[]);
        assert_eq!(encode(&r[..16]).unwrap(), b"\x91\xaescheduleCancel");
        r[8] = 1;
        for size in 0..24 {
            assert!(encode(&r[..size]).is_none());
        }
        assert_eq!(encode(&r).unwrap(), b"\x92\xaescheduleCancel\0");
        r[15] = 1;
        assert!(encode(&r).is_none());
    }
}
