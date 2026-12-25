//! Normal-return amount selection at #115 VA 0x5588940, before the caller cap.

/// Projection of a row with stride 0x510. Signedness follows the operations.
#[derive(Clone, Copy)]
pub struct Row {
    pub token: u64,   // +0x58
    pub marker: i64,  // +0x378
    pub ceiling: i64, // +0x488
    pub used: i64,    // +0x4a8
    pub mode: u8,     // +0x509
}

#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    DestinationBounds,
    NegativeCeiling,
    SourceBounds,
}

/// Events on exceptional paths that can still return an amount.
#[derive(Debug, PartialEq, Eq)]
pub enum Notice {
    CeilingOverflow,
    SpotUnderflow,
    TokenMismatch,
}

/// Endpoints are canonical options. Callbacks capture the same account and state.
/// Feed the successful return to transfer::move_selected_amount. The spot
/// callback returns the two qwords from a found entry, or None for a miss.
pub fn available(
    token: u64,
    source: Option<u64>,
    destination: Option<u64>,
    mut row: impl FnMut(u64) -> Option<Row>,
    row_balance: impl FnOnce(u64, u32, u8) -> i64,
    spot: impl FnOnce(u64) -> Option<[u64; 2]>,
    mut notice: impl FnMut(Notice),
) -> Result<u64, Stop> {
    let mut limit = u64::MAX;
    if let Some(index) = destination {
        let dst = row(index).ok_or(Stop::DestinationBounds)?;
        // 0 - marker has signed overflow only for MIN.
        if dst.marker != i64::MIN {
            if dst.ceiling < 0 {
                return Err(Stop::NegativeCeiling);
            }
            let remaining = dst.ceiling.checked_sub(dst.used).unwrap_or_else(|| {
                notice(Notice::CeilingOverflow);
                i64::MAX
            });
            limit = remaining.max(0) as u64;
        }
    }
    // Even a zero limit does not bypass the source lookup.
    let amount = if let Some(index) = source {
        let src = row(index).ok_or(Stop::SourceBounds)?;
        if src.token != token {
            notice(Notice::TokenMismatch);
            return Ok(0);
        }
        row_balance(index, 4, src.mode).max(0) as u64
    } else {
        let [total, reserved] = spot(token).unwrap_or_default();
        total.checked_sub(reserved).unwrap_or_else(|| {
            notice(Notice::SpotUnderflow);
            0
        }) / 100
    };
    Ok(amount.min(limit))
}
