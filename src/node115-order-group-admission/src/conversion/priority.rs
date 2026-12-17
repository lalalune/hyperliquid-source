//! #115 0x3bf0630. Only the status and successful delay are written.
//! All other bytes belong to the caller's existing result slot.

fn delay(config: &[u8; 64], bid: u32, rows: &[[u8; 56]]) -> Result<f64, u16> {
    let field = |offset: usize| f64::from_le_bytes(config[offset..offset + 8].try_into().unwrap());
    if bid == 0 {
        return Ok(if rows.iter().all(|r| r[9] == 2 && r[0] == 0) {
            0.0
        } else {
            field(40)
        });
    }
    let mut seen = [false; 2];
    for row in rows {
        if row[9] == 3 {
            break;
        }
        if row[9] != 2 || row[0] > 1 {
            return Err(0xb7);
        }
        seen[row[0] as usize] = true;
        let id = u32::from_le_bytes(row[32..36].try_into().unwrap());
        if id >= 100_000_000 && id % 10 < 2 {
            return Err(0xb9);
        }
    }
    // Mixed types lose to any earlier per-row rejection, even on a later row.
    if seen[0] {
        return if seen[1] { Err(0xba) } else { Ok(0.0) };
    }
    let ceiling = field(48);
    let units = f64::from(bid) / 100_000_000.0;
    let capped = if config[..8] == [0; 8] {
        units
    } else {
        ceiling.min(units)
    };
    let weight = 1.0 - capped / ceiling;
    if !(0.0..=1.0).contains(&weight) {
        return Err(0xb6);
    }
    let low = field(32);
    let seconds = low + (field(40) - low).max(0.0) * weight;
    Ok(if seconds == f64::INFINITY {
        (1u128 << 64) as f64
    } else {
        seconds
    })
}

/// Config is the 64-byte snapshot at state +0x43c8. Delay fields and
/// the bid ceiling are assumed finite and nonnegative.
pub fn check(slot: &mut [u8; 112], config: &[u8; 64], bid: u32, rows: &[[u8; 56]]) {
    let status = match delay(config, bid, rows) {
        Ok(value) => {
            slot[8..16].copy_from_slice(&value.to_le_bytes());
            0x1a2
        }
        Err(code) => code,
    };
    slot[..2].copy_from_slice(&status.to_le_bytes());
}
