use alt_state_decode::{H128, User, ValidatorState};
use small_map::SmallMap;
use std::hint::black_box;

#[derive(serde::Deserialize, Eq, PartialEq, Ord, PartialOrd)]
pub struct TokenId(pub H128);
#[derive(serde::Deserialize)]
#[cfg(not(wide_control))]
pub struct Token(pub usize);
#[cfg(wide_control)]
#[derive(serde::Deserialize)]
pub struct Token(pub u64);
type Map = SmallMap<TokenId, Token>;

#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
        // Share MapAccess across key types. Only the TokenId visitor is measured.
        drop(black_box(serde_json::from_str::<SmallMap<User, ValidatorState>>(text)));
        drop(black_box(serde_json::from_str::<SmallMap<String, Token>>(text)));
    }
}
