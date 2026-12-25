// SPDX-License-Identifier: MIT
//! Quote-token reads of the ledger. Not `#[inline]`: the callers see them only after the thin-LTO import.

use crate::ledger::{Ledger, QuoteStatus};

const QUOTE: &str = "quote token (e.g., 1 USDC or USDT)";

pub fn status(ledger: &Ledger, token: usize) -> Option<&QuoteStatus> {
    ledger.quote_token_to_status.get(&token)
}

pub fn is_active(ledger: &Ledger, token: usize) -> bool {
    matches!(ledger.quote_token_to_status.get(&token), Some(QuoteStatus::Active))
}

/// Name of a quote token; token 0 has a fixed one.
pub fn token_name(ledger: &Ledger, token: usize) -> &str {
    if token == 0 {
        "USDC"
    } else {
        &ledger.meta.token(token).name
    }
}

/// Name for the error: the token's name if all rows are one token, else a general text.
pub fn label(ledger: &Ledger, tokens: &[usize]) -> String {
    let name = match single(tokens) {
        Some(token) => token_name(ledger, token),
        None => QUOTE,
    };
    name.to_string()
}

fn single(tokens: &[usize]) -> Option<usize> {
    let first = *tokens.first()?;
    tokens.iter().all(|&token| first == token).then_some(first)
}
