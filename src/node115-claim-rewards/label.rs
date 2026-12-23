use super::alloc::{format, string::String, vec::Vec};

/// Projection of the 344-byte token row read by the event label helper.
/// Uninterpreted regions are kept solely to preserve field offsets.
#[repr(C)]
pub struct TokenLabel {
    pub before_name: [u64; 6],
    pub name: String,
    pub after_name: [u64; 34],
}

/// Relative to the label helper's third argument, not the exchange base.
#[repr(C)]
pub struct LabelContext<B> {
    pub before_tokens: [u64; 3],
    pub tokens: Vec<TokenLabel>,
    pub after_tokens: [u64; 3],
    pub book: B,
}

/// The caller already checked the token index for the quantity lookup.
/// A resolved pair takes precedence even for key zero. The boolean denotes
/// the second side. Both missing keys and book errors use ordinary names.
///
/// # Panics
/// A nonzero fallback key outside the metadata vector fails bounds checking.
pub fn event_label<B, E>(
    key: u64,
    context: &LabelContext<B>,
    lookup: impl FnOnce(&B, u64) -> Result<Option<(u64, bool)>, E>,
) -> String {
    if let Ok(Some((id, second))) = lookup(&context.book, key) {
        let code = id.saturating_mul(10).saturating_add(u64::from(second));
        format!("+{code}")
    } else if key == 0 {
        String::from("USDC")
    } else {
        context.tokens[key as usize].name.clone()
    }
}
