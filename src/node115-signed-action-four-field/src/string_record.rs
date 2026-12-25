use super::{field_str, field_u64, u256_hex, write_str, ContainerMode, HyperliquidChain};
// 0x25e8e80 uses unsigned widths for nonnegative ntli.
fn write_i64(out: &mut Vec<u8>, value: i64) {
    match value {
        0.. => super::write_u64(out, value as u64),
        -32..=-1 => out.push(value as u8),
        -128..=-33 => out.extend_from_slice(&[0xd0, value as u8]),
        -32768..=-129 => {
            out.push(0xd1);
            out.extend_from_slice(&(value as i16).to_be_bytes());
        }
        -2147483648..=-32769 => {
            out.push(0xd2);
            out.extend_from_slice(&(value as i32).to_be_bytes());
        }
        _ => {
            out.push(0xd3);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// Encode the nested action at 0x2bcbbf0 for supported native bodies.
/// The record begins at the native action word.
/// Resolve its strings against a supplied snapshot, never a process pointer.
/// Preserve raw string bytes (no parsing of amounts, JSON or UTF-8).
/// Unsupported tags, invalid selectors and unavailable spans return None.
pub fn encode_string_record(
    prefix: &[u8],
    mode: ContainerMode,
    record: &[u8],
    snapshot_base: u64,
    snapshot: &[u8],
) -> Option<Vec<u8>> {
    let word = |at: usize| Some(u64::from_le_bytes(record.get(at..at + 8)?.try_into().ok()?));
    let span = |at| {
        let len = u32::try_from(word(at + 16)?).ok()? as usize;
        if len == 0 {
            return Some(&[][..]);
        }
        let address = word(at + 8)?;
        address.checked_add(len as u64)?;
        let start = usize::try_from(address.checked_sub(snapshot_base)?).ok()?;
        snapshot.get(start..)?.get(..len)
    };

    let action = word(0)?;
    if matches!(action, 0xbe | 0xd0) {
        // Both writers use the byte-indexed operation table at 0x5f2b60.
        let system = action == 0xbe;
        let (variant, token_at, key) = if system {
            ("SystemBoleAction", 24, "wei")
        } else {
            ("borrowLend", 32, "amount")
        };
        let operations = ["borrow", "supply", "repay", "withdraw"];
        let operation = operations.get(*record.get(token_at + 8)? as usize)?;
        let mut out = prefix.to_vec();
        let map = mode == ContainerMode::Map;
        out.push(if map { 0x84 } else { 0x94 });
        field_str(&mut out, mode, "type", variant.as_bytes());
        field_str(&mut out, mode, "operation", operation.as_bytes());
        field_u64(&mut out, mode, "token", word(token_at)?);
        if map {
            write_str(&mut out, key.as_bytes());
        }
        if system {
            // 0x28cd251 compares a dword, ignoring four padding bytes.
            match u32::from_le_bytes(record[8..12].try_into().ok()?) {
                0 => out.push(0xc0),
                1 => super::write_u64(&mut out, word(16)?),
                _ => return None,
            }
        } else if word(8)? == 1 << 63 {
            // 0x291d458 skips both pointer and length for None.
            out.push(0xc0);
        } else {
            write_str(&mut out, span(8)?);
        }
        return Some(out);
    }
    if action == 0xc7 {
        // 0x290a8c0 treats 2 as absent, retaining the second field.
        let marker = match *record.get(8)? {
            v @ 0..=1 => 0xc2 | v,
            2 => 0xc0,
            _ => return None,
        };
        let mut out = prefix.to_vec();
        let map = mode == ContainerMode::Map;
        out.push(if map { 0x82 } else { 0x92 });
        field_str(&mut out, mode, "type", b"evmUserModify");
        if map {
            write_str(&mut out, b"usingBigBlocks");
        }
        out.push(marker);
        return Some(out);
    }
    if action == 0xc5 {
        // 0x2d3c35e loads a required bool after the chain byte.
        let chain = HyperliquidChain::from_byte(*record.get(48)?)?;
        let flag = *record.get(49)?;
        if flag > 1 {
            return None;
        }
        let mut out = prefix.to_vec();
        let map = mode == ContainerMode::Map;
        out.push(if map { 0x85 } else { 0x95 });
        field_str(&mut out, mode, "type", b"cUserModify");
        field_str(
            &mut out,
            mode,
            "signatureChainId",
            &u256_hex(record[8..40].try_into().ok()?),
        );
        field_str(
            &mut out,
            mode,
            "hyperliquidChain",
            chain.as_str().as_bytes(),
        );
        if map {
            write_str(&mut out, b"extendLongTermStaking");
        }
        out.push(0xc2 | flag);
        field_u64(&mut out, mode, "nonce", word(40)?);
        return Some(out);
    }
    if action == 0xbd {
        // 0x2bce074 advances past the tag. 0x24096e0 writes four
        // consecutive String descriptors, with no chain or nonce fields.
        let mut out = prefix.to_vec();
        out.push(if mode == ContainerMode::Map {
            0x85
        } else {
            0x95
        });
        field_str(&mut out, mode, "type", b"startFeeTrial");
        for (at, key) in [
            (8, "perpAddBaseRate"),
            (32, "perpCrossBaseRate"),
            (56, "spotAddBaseRate"),
            (80, "spotCrossBaseRate"),
        ] {
            field_str(&mut out, mode, key, span(at)?);
        }
        return Some(out);
    }
    if action == 0xdf {
        // 0x2916104 compares a dword, leaving padding before the string.
        let key = match u32::from_le_bytes(record.get(8..12)?.try_into().ok()?) {
            0 => "pct",
            1 => "px",
            _ => return None,
        };
        let asset = u32::from_le_bytes(record.get(88..92)?.try_into().ok()?);
        let buy = *record.get(92)?;
        let reduce = *record.get(93)?;
        if buy > 1 || reduce > 1 {
            return None;
        }
        let map = mode == ContainerMode::Map;
        let mut out = prefix.to_vec();
        out.push(if map { 0x87 } else { 0x97 });
        field_str(&mut out, mode, "type", b"trailingStop");
        field_u64(&mut out, mode, "asset", asset.into());
        if map {
            write_str(&mut out, b"isBuy");
        }
        out.push(0xc2 | buy);
        field_str(&mut out, mode, "sz", span(40)?);
        if map {
            write_str(&mut out, b"reduceOnly");
        }
        out.push(0xc2 | reduce);
        if map {
            write_str(&mut out, b"retracement");
        }
        out.push(0x81);
        field_str(&mut out, ContainerMode::Map, key, span(16)?);
        if map {
            write_str(&mut out, b"activationPx");
        }
        // 0x293d204 skips both pointer and length for the absent price.
        if word(64)? == 1 << 63 {
            out.push(0xc0);
        } else {
            write_str(&mut out, span(64)?);
        }
        return Some(out);
    }
    if action == 0xde {
        // 0x269fc21 tests overflow of 0 - capacity. Only i64::MIN
        // skips the descriptor. The outer tagged map is unconditional.
        let mut out = prefix.to_vec();
        out.push(0x82);
        field_str(
            &mut out,
            ContainerMode::Map,
            "type",
            b"activateOutcomeDeployer",
        );
        if word(8)? == 1 << 63 {
            write_str(&mut out, b"deactivate");
            out.push(0xc0);
        } else {
            write_str(&mut out, b"activate");
            out.push(if mode == ContainerMode::Map {
                0x81
            } else {
                0x91
            });
            field_str(&mut out, mode, "venueName", span(8)?);
        }
        return Some(out);
    }
    if action == 0xd6 {
        // 0x29156b9 compares only the low dword. Ignore padding and
        // leave the payload unread for None, which still emits a field.
        let gas = match u32::from_le_bytes(record.get(8..12)?.try_into().ok()?) {
            0 => None,
            1 => Some(word(16)?),
            _ => return None,
        };
        let slot = word(48)?;
        let ip = span(24)?;
        let mut out = prefix.to_vec();
        out.push(if mode == ContainerMode::Map {
            0x84
        } else {
            0x94
        });
        field_str(&mut out, mode, "type", b"gossipPriorityBid");
        field_u64(&mut out, mode, "slotId", slot);
        field_str(&mut out, mode, "ip", ip);
        if mode == ContainerMode::Map {
            write_str(&mut out, b"maxGas");
        }
        match gas {
            Some(value) => super::write_u64(&mut out, value),
            None => out.push(0xc0),
        }
        return Some(out);
    }
    if action == 0xda {
        // 0x29acd36 reads a single role byte after the token.
        let role = match record.get(16)? {
            0 => "technical",
            1 => "treasury",
            _ => return None,
        };
        let mut out = prefix.to_vec();
        out.push(if mode == ContainerMode::Map {
            0x83
        } else {
            0x93
        });
        field_str(&mut out, mode, "type", b"authorizeAqav2Role");
        field_u64(&mut out, mode, "token", word(8)?);
        field_str(&mut out, mode, "role", role.as_bytes());
        return Some(out);
    }
    if matches!(action, 0xdc | 0xdd) {
        // 0x28ff2d0 and 0x29aba80 put height first on the wire.
        // Only the digest preserves storage order and leading zeroes.
        let v = *record.get(112)?;
        let (name, key) = if action == 0xdc {
            ("voteL1Hash", "l1Hash")
        } else {
            ("voteAbciDigest", "abciDigest")
        };
        let map = mode == ContainerMode::Map;
        let mut out = prefix.to_vec();
        out.push(if map { 0x84 } else { 0x94 });
        field_str(&mut out, mode, "type", name.as_bytes());
        field_u64(&mut out, mode, "height", word(40)?);
        field_str(&mut out, mode, key, &fixed_hex::<66>(&record[8..40]));
        if map {
            write_str(&mut out, b"signature");
        }
        // Shared nested writer 0x2dd30f0 takes two LE U256s and one byte.
        out.push(if map { 0x83 } else { 0x93 });
        for (key, at) in [("r", 48), ("s", 80)] {
            let value = u256_hex(record[at..at + 32].try_into().ok()?);
            field_str(&mut out, mode, key, &value);
        }
        field_u64(&mut out, mode, "v", u64::from(v));
        return Some(out);
    }
    if action == 0xcc {
        // 0x24110d0 reads the numeric rate before advancing to the builder.
        let builder = address_hex(record.get(16..36)?.try_into().ok()?);
        let mut out = prefix.to_vec();
        out.push(if mode == ContainerMode::Map {
            0x83
        } else {
            0x93
        });
        field_str(&mut out, mode, "type", b"SystemApproveBuilderFeeAction");
        field_u64(&mut out, mode, "maxFeeRate", word(8)?);
        field_str(&mut out, mode, "builder", &builder);
        return Some(out);
    }
    if matches!(action, 0xc1 | 0xd8) {
        // 0x2918c90 places the DEX string before the same (u64, bool)
        // pair that 0x2410a50 reads directly after the action word.
        let (name, direction, at, fields) = if action == 0xd8 {
            ("hip3LiquidatorTransfer", "isDeposit", 32, 4)
        } else {
            ("SystemUsdClassTransferAction", "toPerp", 8, 3)
        };
        let flag = *record.get(at + 8)?;
        if flag > 1 {
            return None;
        }
        let map = mode == ContainerMode::Map;
        let mut out = prefix.to_vec();
        out.push(if map { 0x80 } else { 0x90 } | fields);
        field_str(&mut out, mode, "type", name.as_bytes());
        if action == 0xd8 {
            field_str(&mut out, mode, "dex", span(8)?);
        }
        field_u64(&mut out, mode, "ntl", word(at)?);
        if map {
            write_str(&mut out, direction.as_bytes());
        }
        out.push(0xc2 | flag);
        return Some(out);
    }
    if action == 0xaa {
        // 0x28bd1a0 uses two adjacent String niches for nested options.
        const NONE: u64 = 1 << 63;
        let trigger = word(8)?;
        let details = trigger != NONE + 1;
        let raw = word(64)?;
        if raw >= NONE {
            return None;
        }
        let asset = u32::from_le_bytes(record.get(80..84)?.try_into().ok()?);
        // Decimal quantity has eight fractional places before trimming.
        let quantity = format!("{}.{:08}", raw / 100_000_000, raw % 100_000_000);
        let size = quantity.trim_end_matches('0').trim_end_matches('.');
        let map = mode == ContainerMode::Map;
        let header = |n: u8| if map { 0x80 | n } else { 0x90 | n };
        let key = |out: &mut Vec<u8>, name: &[u8]| {
            if map {
                write_str(out, name);
            }
        };
        let flag = |out: &mut Vec<u8>, name: &[u8], at: usize| {
            let b = *record.get(at)?;
            if b > 1 {
                return None;
            }
            key(out, name);
            out.push(0xc2 | b);
            Some(())
        };
        let mut out = prefix.to_vec();
        out.push(header(2 + u8::from(details)));
        field_str(&mut out, mode, "type", b"twapOrder");
        key(&mut out, b"twap");
        out.push(header(6));
        field_u64(&mut out, mode, "a", asset.into());
        flag(&mut out, b"b", 84)?;
        field_str(&mut out, mode, "s", size.as_bytes());
        flag(&mut out, b"r", 85)?;
        field_u64(&mut out, mode, "m", word(72)?);
        flag(&mut out, b"t", 86)?;
        if details {
            key(&mut out, b"details");
            out.push(header(2));
            key(&mut out, b"t");
            if trigger == NONE {
                out.push(0xc0);
            } else {
                out.push(header(2));
                field_str(&mut out, mode, "p", span(8)?);
                flag(&mut out, b"a", 32)?;
            }
            key(&mut out, b"s");
            if word(40)? == NONE {
                out.push(0xc0);
            } else {
                write_str(&mut out, span(40)?);
            }
        }
        return Some(out);
    }
    if matches!(action, 0xab..=0xad) {
        // The asset follows an i64, a String, or a u32 respectively.
        let (variant, at, fields) = match action {
            0xab => ("updateIsolatedMargin", 16, 4),
            0xac => ("topUpIsolatedOnlyMargin", 32, 3),
            _ => ("updateLeverage", 12, 4),
        };
        let integer =
            |at: usize| Some(u32::from_le_bytes(record.get(at..at + 4)?.try_into().ok()?) as u64);
        let map = mode == ContainerMode::Map;
        let mut out = prefix.to_vec();
        out.push(if map { 0x80 } else { 0x90 } | fields);
        field_str(&mut out, mode, "type", variant.as_bytes());
        field_u64(&mut out, mode, "asset", integer(at)?);
        if action == 0xac {
            field_str(&mut out, mode, "leverage", span(8)?);
        } else {
            let flag = *record.get(at + 4)?;
            if flag > 1 {
                return None;
            }
            if map {
                write_str(&mut out, if action == 0xab { b"isBuy" } else { b"isCross" });
            }
            out.push(0xc2 | flag);
            if action == 0xab {
                if map {
                    write_str(&mut out, b"ntli");
                }
                write_i64(&mut out, word(8)? as i64);
            } else {
                field_u64(&mut out, mode, "leverage", integer(8)?);
            }
        }
        return Some(out);
    }
    if action == 0x8d {
        // 0x28fb700 counts the optional fee only when present. Its native
        // option precedes both descriptors, but it is written after nonce.
        let fee = match word(8)? {
            0 => None,
            1 => Some(word(16)?),
            _ => return None,
        };
        let mut out = prefix.to_vec();
        let header = if mode == ContainerMode::Map {
            0x85
        } else {
            0x95
        };
        out.push(header + u8::from(fee.is_some()));
        field_str(&mut out, mode, "type", b"createVault");
        field_str(&mut out, mode, "name", span(24)?);
        field_str(&mut out, mode, "description", span(48)?);
        field_u64(&mut out, mode, "initialUsd", word(72)?);
        field_u64(&mut out, mode, "nonce", word(80)?);
        if let Some(value) = fee {
            field_u64(&mut out, mode, "maxUsdcFee", value);
        }
        return Some(out);
    }
    // Record offsets include the tag. The address follows the two option
    // bytes for vaultModify and both String descriptors for spot transfers.
    let account = match action {
        0xa5 => Some(("subAccountModify", 32, 3)),
        0xa6 => Some(("subAccountTransfer", 16, 4)),
        0xa7 => Some(("subAccountSpotTransfer", 56, 5)),
        0xb0 => Some(("vaultDistribute", 16, 3)),
        0xb1 => Some(("vaultModify", 10, 4)),
        0xb2 => Some(("vaultTransfer", 16, 4)),
        _ => None,
    };
    if let Some((variant, at, fields)) = account {
        let address = address_hex(record.get(at..at + 20)?.try_into().ok()?);
        let map = mode == ContainerMode::Map;
        let mut out = prefix.to_vec();
        out.push(if map { 0x80 } else { 0x90 } | fields);
        field_str(&mut out, mode, "type", variant.as_bytes());
        let key = if action < 0xb0 {
            "subAccountUser"
        } else {
            "vaultAddress"
        };
        field_str(&mut out, mode, key, &address);
        match action {
            0xa5 => {
                // 0x2914e6a branches before reading either pointer or length.
                if word(8)? == 1 << 63 {
                    if map {
                        write_str(&mut out, b"name");
                    }
                    out.push(0xc0);
                } else {
                    field_str(&mut out, mode, "name", span(8)?);
                }
            }
            0xb1 => {
                for (key, value) in [
                    ("allowDeposits", record[8]),
                    ("alwaysCloseOnWithdraw", record[9]),
                ] {
                    if map {
                        write_str(&mut out, key.as_bytes());
                    }
                    out.push(match value {
                        0 | 1 => 0xc2 | value,
                        2 => 0xc0,
                        _ => return None,
                    });
                }
            }
            _ => {
                if action != 0xb0 {
                    let deposit = *record.get(at + 20)?;
                    if deposit > 1 {
                        return None;
                    }
                    if map {
                        write_str(&mut out, b"isDeposit");
                    }
                    out.push(0xc2 | deposit);
                }
                if action == 0xa7 {
                    field_str(&mut out, mode, "token", span(8)?);
                    field_str(&mut out, mode, "amount", span(32)?);
                } else {
                    field_u64(&mut out, mode, "usd", word(8)?);
                }
            }
        }
        return Some(out);
    }
    if action == 0x9d {
        // 0x2bc92c6 selects nil or an inline address. Both occupy the v field.
        let mut out = prefix.to_vec();
        let map = mode == ContainerMode::Map;
        out.push(if map { 0x82 } else { 0x92 });
        field_str(&mut out, mode, "type", b"validatorL1Status");
        if map {
            write_str(&mut out, b"v");
        }
        match *record.get(8)? {
            0 => out.push(0xc0),
            1 => write_str(&mut out, &address_hex(record.get(9..29)?.try_into().ok()?)),
            _ => return None,
        }
        return Some(out);
    }
    // Distinct dispatch arms, each with a single native String at payload +0.
    let text = match action {
        0x8c => Some(("createSubAccount", "name")),
        0x95 => Some(("registerReferrer", "code")),
        0x99 => Some(("setDisplayName", "displayName")),
        0x9c => Some(("validatorL1Stream", "riskFreeRate")),
        0xa0 => Some(("setReferrer", "code")),
        _ => None,
    };
    if let Some((variant, key)) = text {
        let value = span(8)?;
        let mut out = prefix.to_vec();
        out.push(if mode == ContainerMode::Map {
            0x82
        } else {
            0x92
        });
        field_str(&mut out, mode, "type", variant.as_bytes());
        field_str(&mut out, mode, key, value);
        return Some(out);
    }
    if matches!(action, 0x91 | 0xa8) {
        // 0x2d3ea40 has no wei word. At 0x2408af0 it precedes nonce
        // in memory but follows the validator address on the wire.
        let (variant, address_key, flag_key, nonce_at, count) = match action {
            0x91 => ("linkStakingUser", "user", "isFinalize", 40, 6),
            _ => ("tokenDelegate", "validator", "isUndelegate", 48, 7),
        };
        let address_at = nonce_at + 8;
        let chain_at = address_at + 20;
        let chain = HyperliquidChain::from_byte(*record.get(chain_at)?)?;
        let flag = *record.get(chain_at + 1)?;
        if flag > 1 {
            return None;
        }
        let mut out = prefix.to_vec();
        out.push(
            if mode == ContainerMode::Map {
                0x80
            } else {
                0x90
            } | count,
        );
        field_str(&mut out, mode, "type", variant.as_bytes());
        field_str(
            &mut out,
            mode,
            "signatureChainId",
            &u256_hex(record[8..40].try_into().ok()?),
        );
        field_str(
            &mut out,
            mode,
            "hyperliquidChain",
            chain.as_str().as_bytes(),
        );
        field_str(
            &mut out,
            mode,
            address_key,
            &address_hex(record[address_at..chain_at].try_into().ok()?),
        );
        if action == 0xa8 {
            field_u64(&mut out, mode, "wei", word(40)?);
        }
        if mode == ContainerMode::Map {
            write_str(&mut out, flag_key.as_bytes());
        }
        out.push(0xc2 | flag);
        field_u64(&mut out, mode, "nonce", word(nonce_at)?);
        return Some(out);
    }
    if action == 0xd4 {
        // 0x240e9f8 reads only the first byte after the action word.
        let selector = *b"eizup".get(*record.get(8)? as usize)?;
        let mut out = prefix.to_vec();
        if mode == ContainerMode::Map {
            out.push(0x82);
            write_str(&mut out, b"type");
        } else {
            out.push(0x92);
        }
        write_str(&mut out, b"agentSetAbstraction");
        field_str(&mut out, mode, "abstraction", &[selector]);
        return Some(out);
    }
    if matches!(action, 0xcf | 0xd2 | 0xd3) {
        // 0x240d140 places chain before enabled. 0x240dec0 puts it last.
        let pair = record.get(68..70)?;
        let (variant, chain, flag) = match action {
            0xcf => ("userDexAbstraction", pair[0], pair[1]),
            0xd2 => ("userPortfolioMargin", pair[0], pair[1]),
            _ => ("userSetAbstraction", pair[1], pair[0]),
        };
        let chain = HyperliquidChain::from_byte(chain)?;
        let mut out = prefix.to_vec();
        if mode == ContainerMode::Map {
            out.push(0x86);
            write_str(&mut out, b"type");
        } else {
            out.push(0x96);
        }
        write_str(&mut out, variant.as_bytes());
        field_str(
            &mut out,
            mode,
            "signatureChainId",
            &u256_hex(record[8..40].try_into().ok()?),
        );
        field_str(
            &mut out,
            mode,
            "hyperliquidChain",
            chain.as_str().as_bytes(),
        );
        field_str(
            &mut out,
            mode,
            "user",
            &address_hex(record[48..68].try_into().ok()?),
        );
        if action == 0xd3 {
            // 0x24596e7 indexes only the low byte of the dword.
            let selector = *b"eizup".get(flag as usize)?;
            field_str(&mut out, mode, "abstraction", &[selector]);
        } else {
            if flag > 1 {
                return None;
            }
            if mode == ContainerMode::Map {
                write_str(&mut out, b"enabled");
            }
            out.push(0xc2 | flag);
        }
        field_u64(&mut out, mode, "nonce", word(40)?);
        return Some(out);
    }
    if matches!(action, 0xbc | 0x87) {
        // 0x240ba90 and 0x2d3df10 place the 20-byte address between nonce and chain.
        let chain = HyperliquidChain::from_byte(*record.get(92)?)?;
        let address = address_hex(record.get(72..92)?.try_into().ok()?);
        let mut out = prefix.to_vec();
        if mode == ContainerMode::Map {
            out.push(0x86);
            write_str(&mut out, b"type");
        } else {
            out.push(0x96);
        }
        let agent = action == 0x87;
        write_str(
            &mut out,
            if agent {
                b"approveAgent"
            } else {
                b"approveBuilderFee"
            },
        );
        field_str(
            &mut out,
            mode,
            "signatureChainId",
            &u256_hex(record[32..64].try_into().ok()?),
        );
        field_str(
            &mut out,
            mode,
            "hyperliquidChain",
            chain.as_str().as_bytes(),
        );
        if agent {
            field_str(&mut out, mode, "agentAddress", &address);
            // 0x2d3e17d tests the capacity word before loading the span.
            if word(8)? == 1 << 63 {
                if mode == ContainerMode::Map {
                    write_str(&mut out, b"agentName");
                }
                out.push(0xc0);
            } else {
                field_str(&mut out, mode, "agentName", span(8)?);
            }
        } else {
            field_str(&mut out, mode, "maxFeeRate", span(8)?);
            field_str(&mut out, mode, "builder", &address);
        }
        field_u64(&mut out, mode, "nonce", word(64)?);
        return Some(out);
    }
    let (variant, keys, to_perp, timestamp): (_, &[&str], _, _) = match action {
        0xbb => ("convertToMultiSigUser", &["signers"], None, "nonce"),
        0xb9 => {
            let flag = *record.get(72)?;
            if flag > 1 {
                return None;
            }
            ("usdClassTransfer", &["amount"], Some(flag), "nonce")
        }
        // 0x2407270 passes descriptor five to the amount writer at 0x24599a0.
        0xcb | 0xd7 => (
            if action == 0xcb {
                "sendAsset"
            } else {
                "agentSendAsset"
            },
            &[
                "destination",
                "sourceDex",
                "destinationDex",
                "token",
                "amount",
                "fromSubAccount",
            ],
            None,
            "nonce",
        ),
        0xa3 => (
            "spotSend",
            &["destination", "token", "amount"],
            None,
            "time",
        ),
        // Both slots call 0x2412830 with distinct type literals.
        0xae => ("usdSend", &["destination", "amount"], None, "time"),
        0xb6 => ("withdraw3", &["destination", "amount"], None, "time"),
        _ => return None,
    };
    // Each native string occupies capacity, pointer and length, in that order.
    let after_spans = 8 + keys.len() * 24;
    // 0x2409e80 reads nonce at payload +0x90 directly after the six
    // strings. Only the chain-bearing records carry a U256 before it.
    let agent = action == 0xd7;
    let time_at = if agent { after_spans } else { after_spans + 32 };
    let time = word(time_at)?;
    let mut out = prefix.to_vec();
    let count = (if agent { 2 } else { 4 }) + keys.len() as u8 + u8::from(to_perp.is_some());
    match mode {
        ContainerMode::Map => {
            out.push(0x80 | count);
            write_str(&mut out, b"type");
        }
        ContainerMode::Array => out.push(0x90 | count),
    }
    write_str(&mut out, variant.as_bytes());
    if !agent {
        let id = record.get(after_spans..time_at)?.try_into().ok()?;
        let chain_at = time_at + 8 + usize::from(to_perp.is_some());
        let chain = HyperliquidChain::from_byte(*record.get(chain_at)?)?;
        field_str(&mut out, mode, "signatureChainId", &u256_hex(id));
        field_str(
            &mut out,
            mode,
            "hyperliquidChain",
            chain.as_str().as_bytes(),
        );
    }
    for (index, key) in keys.iter().enumerate() {
        field_str(&mut out, mode, key, span(8 + index * 24)?);
    }
    if let Some(flag) = to_perp {
        if mode == ContainerMode::Map {
            write_str(&mut out, b"toPerp");
        }
        out.push(0xc2 | flag);
    }
    field_u64(&mut out, mode, timestamp, time);
    Some(out)
}

// 0x24a5850 passes a zero trim flag to 0x2eabb50.
pub(super) fn address_hex(bytes: &[u8; 20]) -> [u8; 42] {
    fixed_hex(bytes)
}

fn fixed_hex<const N: usize>(bytes: &[u8]) -> [u8; N] {
    assert_eq!(N, 2 + 2 * bytes.len());
    let mut text = [0; N];
    text[..2].copy_from_slice(b"0x");
    for (digits, byte) in text[2..].chunks_exact_mut(2).zip(bytes) {
        digits[0] = super::hex_digit(byte >> 4);
        digits[1] = super::hex_digit(byte & 15);
    }
    text
}

#[cfg(test)]
mod tests {
    #[test]
    fn fee_trial_preserves_four_rates_and_requires_the_last_length() {
        let mut record = [0xff; 104];
        record[..8].copy_from_slice(&0xbdu64.to_le_bytes());
        for (at, offset, len) in [(8, 3u64, 1u64), (32, 0, 2), (56, 2, 1), (80, 4, 0)] {
            record[at + 8..at + 16].copy_from_slice(&(100 + offset).to_le_bytes());
            record[at + 16..at + 24].copy_from_slice(&len.to_le_bytes());
        }
        let encode = |bytes: &[u8]| {
            crate::encode_action_record(b"!", ContainerMode::Array, bytes, 100, b"abcd")
        };
        assert_eq!(
            encode(&record).as_deref(),
            Some(&b"!\x95\xadstartFeeTrial\xa1d\xa2ab\xa1c\xa0"[..])
        );
        for end in 0..104 {
            assert!(encode(&record[..end]).is_none());
        }
        record[96] = 1;
        assert!(encode(&record).is_none());
        record[96] = 0;
        record[7] = 1;
        assert!(encode(&record).is_none());
    }

    #[test]
    fn twap_order_absent_details_skip_both_poisoned_spans() {
        let mut r = [0xff; 87];
        r[..8].copy_from_slice(&0xaau64.to_le_bytes());
        r[8..16].copy_from_slice(&((1u64 << 63) + 1).to_le_bytes());
        r[64..].fill(0);
        r[64..72].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        let encode =
            |bytes: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, bytes, 0, &[]);
        for end in 0..87 {
            assert!(encode(&r[..end]).is_none());
        }
        assert_eq!(
            encode(&r).unwrap(),
            b"\x92\xa9twapOrder\x96\0\xc2\xa210\xc2\0\xc2"
        );
        r[8] = 0;
        assert!(encode(&r).is_none());
        r[40..48].copy_from_slice(&(1u64 << 63).to_le_bytes());
        assert_eq!(
            encode(&r).unwrap(),
            b"\x93\xa9twapOrder\x96\0\xc2\xa210\xc2\0\xc2\x92\xc0\xc0"
        );
    }

    #[test]
    fn vault_fee_omission_and_zero_have_distinct_counts() {
        let mut r = [0; 88];
        r[0] = 0x8d;
        r[16..24].fill(255);
        r[32] = 1;
        r[40] = 1;
        r[64] = 1;
        r[72] = 127;
        r[80] = 128;
        let encode = |r: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, r, 0, b"DN");
        for end in 0..88 {
            assert!(encode(&r[..end]).is_none());
        }
        assert_eq!(
            encode(&r).unwrap(),
            b"\x95\xabcreateVault\xa1N\xa1D\x7f\xcc\x80"
        );
        r[8] = 1;
        r[16..24].fill(0);
        assert_eq!(
            encode(&r).unwrap(),
            b"\x96\xabcreateVault\xa1N\xa1D\x7f\xcc\x80\x00"
        );
        r[15] = 1;
        assert!(encode(&r).is_none());
    }

    use super::*;
    #[test]
    fn trailing_stop_retains_nested_map_and_absent_price() {
        let mut r = [0; 94];
        r[0] = 0xdf;
        let encode = |r: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
        assert_eq!(
            encode(&r).unwrap(),
            b"\x97\xactrailingStop\0\xc2\xa0\xc2\x81\xa3pct\xa0\xa0"
        );
        r[8] = 1;
        r[12..16].fill(0xff);
        r[71] = 0x80;
        r[72..88].fill(0xff);
        assert_eq!(
            encode(&r).unwrap(),
            b"\x97\xactrailingStop\0\xc2\xa0\xc2\x81\xa2px\xa0\xc0"
        );
        assert!(encode(&r[..93]).is_none());
        r[9] = 1;
        assert!(encode(&r).is_none());
    }

    #[test]
    fn outcome_deployer_empty_venue_is_still_active() {
        let mut r = [0; 32];
        r[0] = 0xde;
        let encode = |r: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
        assert_eq!(
            encode(&r).unwrap(),
            b"\x82\xa4type\xb7activateOutcomeDeployer\xa8activate\x91\xa0"
        );
        assert!(encode(&r[..31]).is_none());
        r[15] = 0x80;
        assert_eq!(
            encode(&r[..16]).unwrap(),
            b"\x82\xa4type\xb7activateOutcomeDeployer\xaadeactivate\xc0"
        );
        assert!(encode(&r[..15]).is_none());
        r[8] = 1;
        assert!(encode(&r[..16]).is_none());
    }

    #[test]
    fn aqav2_role_follows_the_full_token() {
        let mut r = [0; 17];
        r[0] = 0xda;
        let encode = |r: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
        assert_eq!(
            encode(&r).unwrap(),
            b"\x93\xb2authorizeAqav2Role\0\xa9technical"
        );
        r[15] = 1;
        r[16] = 1;
        assert_eq!(
            encode(&r).unwrap(),
            b"\x93\xb2authorizeAqav2Role\xcf\x01\0\0\0\0\0\0\0\xa8treasury"
        );
        assert!(encode(&r[..16]).is_none());
        r[16] = 2;
        assert!(encode(&r).is_none());
    }

    #[test]
    fn priority_bid_retains_absent_gas_position() {
        let mut r = [0; 56];
        r[0] = 0xd6;
        let encode = |r: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
        r[12..24].fill(0xff);
        assert_eq!(encode(&r).unwrap(), b"\x94\xb1gossipPriorityBid\0\xa0\xc0");
        r[8] = 1;
        r[16..24].copy_from_slice(&256u64.to_le_bytes());
        assert_eq!(
            encode(&r).unwrap(),
            b"\x94\xb1gossipPriorityBid\0\xa0\xcd\x01\0"
        );
        assert!(encode(&r[..55]).is_none());
        r[8] = 2;
        assert!(encode(&r).is_none());
    }

    #[test]
    fn vote_digest_and_signature_have_different_hex_rules() {
        for (tag, name) in [
            (0xdc, &b"\xaavoteL1Hash"[..]),
            (0xdd, b"\xaevoteAbciDigest"),
        ] {
            let mut r = [0; 113];
            r[0] = tag;
            let encode =
                |r: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
            // Parent frozen tuples at indices 86 and 87.
            let expected = [
                &b"\x94"[..],
                name,
                b"\0\xd9B0x0000000000000000000000000000000000000000000000000000000000000000",
                b"\x93\xa30x0\xa30x0\0",
            ]
            .concat();
            assert_eq!(encode(&r).unwrap(), expected);
            for end in 0..113 {
                assert_eq!(encode(&r[..end]), None);
            }
            r[39] = 0xab;
            r[49] = 1;
            r[80] = 15;
            r[112] = 128;
            assert!(encode(&r)
                .unwrap()
                .ends_with(b"ab\x93\xa50x100\xa30xf\xcc\x80"));
        }
    }

    #[test]
    fn system_builder_fee_uses_numeric_rate_and_fixed_address() {
        let mut r = [0; 36];
        r[0] = 0xcc;
        let encode = |r: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
        // Frozen delayed-action-wire slot 70, flags 24.
        assert_eq!(encode(&r).unwrap(),
            b"\x93\xbdSystemApproveBuilderFeeAction\0\xd9*0x0000000000000000000000000000000000000000");
        for end in 0..36 {
            assert_eq!(encode(&r[..end]), None);
        }
        r[8..16].fill(255);
        r[16] = 0xab;
        r[35] = 0xcd;
        assert!(encode(&r).unwrap().ends_with(
            b"\xcf\xff\xff\xff\xff\xff\xff\xff\xff\xd9*0xab000000000000000000000000000000000000cd"
        ));
    }

    #[test]
    fn transfer_direction_follows_the_full_unsigned_amount() {
        // Tuple records 59 and 82 in delayed-action-wire/records.tsv.
        for (tag, len, expected) in [
            (0xc1, 17, &b"\x93\xbcSystemUsdClassTransferAction\0\xc2"[..]),
            (0xd8, 41, &b"\x94\xb6hip3LiquidatorTransfer\xa0\0\xc2"[..]),
        ] {
            let mut r = vec![0; len];
            r[0] = tag;
            let encode =
                |r: &[u8]| crate::encode_action_record(&[], ContainerMode::Array, r, 0, &[]);
            assert_eq!(encode(&r).as_deref(), Some(expected));
            for end in 0..len {
                assert_eq!(encode(&r[..end]), None);
            }
            r[len - 9..].fill(0xff);
            assert_eq!(encode(&r), None);
            r[len - 1] = 1;
            assert!(encode(&r)
                .unwrap()
                .ends_with(&[0xcf, 255, 255, 255, 255, 255, 255, 255, 255, 0xc3]));
        }
    }
    #[test]
    fn margin_records_require_distinct_initialized_extents() {
        for (tag, len) in [(0xab, 21), (0xac, 36), (0xad, 17)] {
            let mut r = [0; 36];
            r[0] = tag;
            let encode = |n| crate::encode_action_record(&[], ContainerMode::Map, &r[..n], 0, &[]);
            for end in 0..len {
                assert!(encode(end).is_none());
            }
            assert!(encode(len).is_some());
        }
        let mut r = [0; 21];
        r[0] = 0xab;
        r[8..16].copy_from_slice(&(-33i64).to_le_bytes());
        r[16] = 129;
        r[20] = 1;
        assert_eq!(
            crate::encode_action_record(&[], ContainerMode::Map, &r, 0, &[]).unwrap(),
            b"\x84\xa4type\xb4updateIsolatedMargin\xa5asset\xcc\x81\xa5isBuy\xc3\xa4ntli\xd0\xdf"
        );
    }

    #[test]
    fn account_records_end_at_the_last_address_or_direction_byte() {
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, &[]);
        for (tag, len) in [
            (0xa5, 52),
            (0xa6, 37),
            (0xa7, 77),
            (0xb0, 36),
            (0xb1, 30),
            (0xb2, 37),
        ] {
            let mut record = [0; 77];
            record[0] = tag;
            for end in 0..len {
                assert!(encode(&record[..end]).is_none());
            }
            let expected = encode(&record[..len]).unwrap();
            record[len..].fill(255);
            assert_eq!(encode(&record).unwrap(), expected);
        }
    }

    #[test]
    fn vault_options_are_independent_and_keep_both_positions() {
        let mut record = [0; 30];
        record[0] = 0xb1;
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, &[]);
        record[8..10].copy_from_slice(&[2, 1]);
        assert!(encode(&record).unwrap().ends_with(&[0xc0, 0xc3]));
        record[8..10].copy_from_slice(&[0, 2]);
        assert!(encode(&record).unwrap().ends_with(&[0xc2, 0xc0]));
        record[9] = 3;
        assert!(encode(&record).is_none());
    }

    #[test]
    fn validator_status_keeps_nil_and_requires_all_present_address_bytes() {
        let mut record = [0; 29];
        record[0] = 0x9d;
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Map, r, 0, &[]);
        assert_eq!(
            encode(&record[..9]).unwrap(),
            b"\x82\xa4type\xb1validatorL1Status\xa1v\xc0"
        );
        record[8] = 1;
        for end in 0..29 {
            assert!(encode(&record[..end]).is_none());
        }
        record[28] = 0xab;
        assert!(encode(&record)
            .unwrap()
            .ends_with(b"\xd9\x2a0x00000000000000000000000000000000000000ab"));
        record[8] = 2;
        assert!(encode(&record).is_none());
    }

    #[test]
    fn text_fields_require_the_length_word_even_for_empty_values() {
        for tag in [0x8c, 0x95, 0x99, 0x9c, 0xa0] {
            let mut record = [0; 32];
            record[0] = tag;
            let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Map, r, 0, b"AB");
            for end in 0..32 {
                assert!(encode(&record[..end]).is_none());
            }
            assert_eq!(encode(&record).unwrap().last(), Some(&0xa0));
            record[16] = 1;
            record[24] = 1;
            assert!(encode(&record).unwrap().ends_with(b"\xa1B"));
            record[24] = 2;
            assert!(encode(&record).is_none());
        }
    }

    #[test]
    fn agent_transfer_ends_at_nonce_without_chain_fields() {
        let mut record = [0; 193];
        record[0] = 0xd7;
        record[152..160].copy_from_slice(&256u64.to_le_bytes());
        record[160..].fill(255);
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, &[]);
        for end in 0..160 {
            assert!(encode(&record[..end]).is_none());
        }
        let expected = b"\x98\xaeagentSendAsset\xa0\xa0\xa0\xa0\xa0\xa0\xcd\x01\x00";
        assert_eq!(encode(&record[..160]).unwrap(), expected);
        assert_eq!(encode(&record).unwrap(), expected);
        record[0] = 0xcb;
        assert!(encode(&record[..160]).is_none());
    }

    #[test]
    fn send_asset_keeps_all_six_spans_even_when_empty() {
        let mut record = [0; 193];
        record[0] = 0xcb;
        record[184] = 127;
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 10, b"abcdef");
        for end in 0..193 {
            assert!(encode(&record[..end]).is_none());
        }
        assert!(encode(&record)
            .unwrap()
            .ends_with(b"\xa0\xa0\xa0\xa0\xa0\xa0\x7f"));
        for i in 0..6 {
            record[16 + i * 24] = 10 + i as u8;
            record[24 + i * 24] = 1;
        }
        let out = encode(&record).unwrap();
        assert!(out.starts_with(b"\x9a\xa9sendAsset"));
        assert!(out.ends_with(b"\xa1a\xa1b\xa1c\xa1d\xa1e\xa1f\x7f"));
    }

    #[test]
    fn staking_link_uses_shorter_address_and_flag_offsets() {
        let mut r = [0; 70];
        r[0] = 0x91;
        r[40] = 128;
        r[67] = 0xaf;
        r[68] = 3;
        r[69] = 1;
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, &[]);
        for end in 0..70 {
            assert_eq!(encode(&r[..end]), None);
        }
        let bytes = encode(&r).unwrap();
        assert!(bytes.starts_with(b"\x96\xaflinkStakingUser\xa30x0\xa7Mainnet\xd9\x2a0x"));
        assert!(bytes.ends_with(b"00af\xc3\xcc\x80"));
        r[69] = 2;
        assert_eq!(encode(&r), None);
        r[69] = 0;
        r[0] = 0xa8;
        assert_eq!(encode(&r), None);
    }

    #[test]
    fn delegation_keeps_wei_and_nonce_on_opposite_sides_of_flag() {
        let mut r = [0; 78];
        r[0] = 0xa8;
        r[40] = 128;
        r[48..56].copy_from_slice(&65536u64.to_le_bytes());
        r[75] = 0xab;
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, &[]);
        for end in 0..78 {
            assert!(encode(&r[..end]).is_none());
        }
        for flag in 0..=255 {
            r[77] = flag;
            if flag < 2 {
                let bytes = encode(&r).unwrap();
                assert!(bytes.starts_with(b"\x97\xadtokenDelegate"));
                assert!(bytes.ends_with(
                    &[&b"00ab\xcc\x80"[..], &[0xc2 | flag], b"\xce\0\x01\0\0"].concat()
                ));
            } else {
                assert!(encode(&r).is_none());
            }
        }
    }

    #[test]
    fn agent_has_only_an_abstraction_byte() {
        let mut record = [0; 9];
        record[0] = 0xd4;
        for mode in [ContainerMode::Array, ContainerMode::Map] {
            let encode = |r: &[u8]| encode_string_record(&[], mode, r, 0, &[]);
            assert!(encode(&record[..8]).is_none());
            for flag in 0..=255 {
                record[8] = flag;
                let head: &[u8] = match mode {
                    ContainerMode::Array => b"\x92\xb3agentSetAbstraction\xa1",
                    ContainerMode::Map => b"\x82\xa4type\xb3agentSetAbstraction\xababstraction\xa1",
                };
                let expected = b"eizup".get(flag as usize).map(|&v| [head, &[v]].concat());
                assert_eq!(encode(&record), expected);
            }
        }
    }

    #[test]
    fn enabled_follows_chain_for_both_user_variants() {
        for (tag, name) in [(0xcf, "userDexAbstraction"), (0xd2, "userPortfolioMargin")] {
            let mut record = [0; 70];
            record[0] = tag;
            record[68] = 2;
            for enabled in 0..=255 {
                record[69] = enabled;
                let result = encode_string_record(&[], ContainerMode::Map, &record, 0, &[]);
                if enabled <= 1 {
                    let out = result.unwrap();
                    assert_eq!(&out[7..7 + name.len()], name.as_bytes());
                    assert!(out.ends_with(
                        &[&b"\xa7enabled"[..], &[0xc2 | enabled], b"\xa5nonce\x00"].concat()
                    ));
                } else {
                    assert!(result.is_none());
                }
            }
        }
    }

    #[test]
    fn abstraction_uses_one_byte_before_chain() {
        let mut record = [0; 70];
        record[0] = 0xd3;
        record[69] = 3;
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Map, r, 0, &[]);
        for end in 0..70 {
            assert!(encode(&record[..end]).is_none());
        }
        for flag in 0..=255 {
            record[68] = flag;
            let result = encode(&record);
            if let Some(code) = b"eizup".get(flag as usize) {
                let out = result.unwrap();
                assert!(out.ends_with(
                    &[&b"\xababstraction\xa1"[..], &[*code], b"\xa5nonce\x00"].concat()
                ));
            } else {
                assert!(result.is_none());
            }
        }
    }

    #[test]
    fn agent_name_absence_skips_span_and_preserves_key() {
        let mut r = [0; 93];
        r[0] = 0x87;
        r[15] = 0x80;
        r[16..32].fill(255);
        r[64] = 128;
        let encode = |r: &[u8], mode| encode_string_record(&[], mode, r, 0, &[]);
        let map = encode(&r, ContainerMode::Map).unwrap();
        assert!(map.ends_with(b"\xa9agentName\xc0\xa5nonce\xcc\x80"));
        let nil = encode(&r, ContainerMode::Array).unwrap();
        assert!(nil.ends_with(b"\xc0\xcc\x80"));
        r[8] = 1;
        assert!(encode(&r, ContainerMode::Map).is_none());
        r[8..32].fill(0);
        let empty = encode(&r, ContainerMode::Array).unwrap();
        assert_eq!(nil[..nil.len() - 3], empty[..empty.len() - 3]);
        assert!(empty.ends_with(b"\xa0\xcc\x80"));
    }

    #[test]
    fn builder_preserves_leading_zeroes_and_nonce_width() {
        let mut r = [0; 93];
        r[0] = 0xbc;
        r[24] = 2;
        r[32] = 15;
        r[68] = 1;
        r[73] = 0xab;
        r[91] = 0xcd;
        r[92] = 3;
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, b"1%");
        for n in 0..93 {
            assert!(encode(&r[..n]).is_none());
        }
        assert_eq!(encode(&r).unwrap(),
            b"\x96\xb1approveBuilderFee\xa30xf\xa7Mainnet\xa21%\xd9\x2a0x00ab0000000000000000000000000000000000cd\xcf\0\0\0\x01\0\0\0\0");
        r[92] = 4;
        assert!(encode(&r).is_none());
    }

    #[test]
    fn span_is_bounded_by_length_and_snapshot() {
        let mut r = [0; 73];
        r[0] = 0xbb;
        r[8] = 250;
        r[16] = 11;
        r[24] = 2;
        let encode = |r: &[u8]| encode_string_record(&[9], ContainerMode::Array, r, 10, b"!ab");
        assert_eq!(
            encode(&r).unwrap(),
            b"\x09\x95\xb5convertToMultiSigUser\xa30x0\xa5Local\xa2ab\x00"
        );
        r[24] = 3;
        assert!(encode(&r).is_none());
        r[16] = 9;
        r[24] = 1;
        assert!(encode(&r).is_none());
        r[16..24].fill(255);
        assert!(encode_string_record(&[], ContainerMode::Map, &r, u64::MAX, b"x").is_none());
        r[24] = 0;
        assert!(encode(&r).unwrap().ends_with(&[0xa0, 0]));
    }

    #[test]
    fn layouts_do_not_share_the_chain_offset() {
        let mut r = [0; 74];
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, &[]);
        r[0] = 0xb9;
        for n in 0..74 {
            assert!(encode(&r[..n]).is_none());
        }
        r[73] = 3;
        for flag in [0, 1] {
            r[72] = flag;
            let bytes = encode(&r).unwrap();
            assert_eq!(bytes[0], 0x96);
            assert!(bytes.ends_with(&[0xa0, 0xc2 | flag, 0]));
            assert!(bytes.windows(7).any(|s| s == b"Mainnet"));
        }
        r[72] = 2;
        assert!(encode(&r).is_none());
        r[0] = 0xbb;
        assert!(encode(&r[..73]).unwrap().ends_with(b"Testnet\xa0\x00"));
        r[72] = 4;
        assert!(encode(&r).is_none());
        r[0] = 0xba;
        r[72] = 0;
        assert!(encode(&r).is_none());
    }

    #[test]
    fn string_marker_widths() {
        let mut r = [0; 73];
        r[0] = 0xbb;
        for (n, marker) in [
            (31usize, &[0xbf][..]),
            (32, &[0xd9, 32]),
            (255, &[0xd9, 255]),
            (256, &[0xda, 1, 0]),
            (65535, &[0xda, 255, 255]),
            (65536, &[0xdb, 0, 1, 0, 0]),
        ] {
            r[24..32].copy_from_slice(&(n as u64).to_le_bytes());
            let out = encode_string_record(&[], ContainerMode::Map, &r, 0, &vec![255; n]).unwrap();
            let start = out.windows(8).position(|w| w == b"\xa7signers").unwrap() + 8;
            assert!(out[start..].starts_with(marker));
            assert_eq!(&out[start + marker.len() + n..], b"\xa5nonce\x00");
        }
    }

    #[test]
    fn two_span_dispatch_and_time() {
        let mut r = [0; 97];
        r[16] = 2;
        r[24] = 1;
        r[48] = 2;
        r[56] = 15;
        r[88..96].fill(255);
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, b"12D");
        for (word, name) in [(0xae, &b"\xa7usdSend"[..]), (0xb6, b"\xa9withdraw3")] {
            r[0] = word;
            for n in 0..97 {
                assert!(encode(&r[..n]).is_none());
            }
            assert_eq!(
                encode(&r).unwrap(),
                [
                    &[0x96][..],
                    name,
                    b"\xa30xf\xa5Local\xa1D\xa212\xcf",
                    &[255; 8]
                ]
                .concat()
            );
        }
        for at in [16, 40] {
            let mut bad = r;
            bad[at] = 3;
            assert!(encode(&bad).is_none());
            bad[at + 8..at + 16].fill(0);
            assert!(encode(&bad).is_some());
        }
        r[1] = 1;
        assert!(encode(&r).is_none());
    }

    #[test]
    fn spot_send_three_descriptors_and_time_width() {
        let mut r = [0; 121];
        r[0] = 0xa3;
        // The token and amount share storage, destination comes last in memory.
        r[16] = 3;
        r[24] = 1;
        r[48] = 3;
        r[64] = 1;
        r[72] = 2;
        r[120] = 3;
        let encode = |r: &[u8], mode| encode_string_record(&[], mode, r, 0, b"T12D");
        assert!(encode(&r[..120], ContainerMode::Map).is_none());
        for (time, marker) in [
            (127u64, &[127][..]),
            (128, &[0xcc, 128]),
            (256, &[0xcd, 1, 0]),
            (65536, &[0xce, 0, 1, 0, 0]),
            (1 << 32, &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0]),
        ] {
            r[112..120].copy_from_slice(&time.to_le_bytes());
            let array = encode(&r, ContainerMode::Array).unwrap();
            assert_eq!(
                array,
                [
                    &b"\x97\xa8spotSend\xa30x0\xa7Mainnet\xa1D\xa3T12\xa212"[..],
                    marker
                ]
                .concat()
            );
            let map = encode(&r, ContainerMode::Map).unwrap();
            assert_eq!(map[0], 0x87);
            assert!(
                map.ends_with(&[&b"\xa5token\xa3T12\xa6amount\xa212\xa4time"[..], marker].concat())
            );
        }
        r[120] = 4;
        assert!(encode(&r, ContainerMode::Map).is_none());
    }
}
