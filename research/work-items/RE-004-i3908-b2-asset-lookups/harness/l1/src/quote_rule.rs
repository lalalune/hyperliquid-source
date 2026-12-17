#![forbid(unsafe_code)]
//! Quote-token predicate. It lives in its own module because the target's
//! `"USDT0"` comparison reads the literal from `.rodata` (`0x7bc384`) instead of
//! folding it to immediates, i.e. the body was imported from another CGU.

use crate::spot_meta::SpotMeta;

/// True unless the quote is token 0, a token `<= 0x56e` while `*chain == 2`,
/// or the token named `USDT0`.
pub(crate) fn is_other_quote(meta: &SpotMeta, quote: usize, chain: &u8) -> bool {
    !(quote == 0 || (quote <= 0x56e && *chain == 2) || meta.token(quote).name == "USDT0")
}
