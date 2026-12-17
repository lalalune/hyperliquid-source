//! `l1/src/dex_registry/clearinghouses.rs` (node #115 code unit `0x4469de0..0x446c200`).
use dexreg_ext::{lazy_init, Clearinghouse, Clearinghouses, L1Err};
use std::sync::LazyLock;

/// Perp DEX name validation failure; the three messages are the `.rodata` strings
/// `0x7d230a` (53 B), `0x7d233f` (25 B) and `0x7d2358` (48 B), selected through the length table
/// `0x7d35d0` and the relative offset table `0x7d35e8`.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum DexNameError {
    Length,
    Canonical,
    LowerCase,
}

impl DexNameError {
    fn as_str(self) -> &'static str {
        match self {
            DexNameError::Length => "Perp DEX name must be between 2 and 4 characters long",
            DexNameError::Canonical => "cannot use canonical name",
            DexNameError::LowerCase => "Perp DEX name only accepts lower case characters",
        }
    }
}

/// Node #115 `0x446a860..0x446a8d2`: owned-message error for a rejected perp DEX name.
/// The target has one direct caller (`0x446a316`) in the same code unit.
#[inline(never)]
fn dex_name_error(kind: DexNameError) -> L1Err {
    L1Err::Msg(kind.as_str().to_string())
}

/// Caller shape for [`dex_name_error`]; the body is not compared with the target.
#[inline(never)]
pub fn validate_name(slot: &mut L1Err, name: &str) {
    let kind = if name.len() < 2 || name.len() > 4 {
        DexNameError::Length
    } else if name == "hl" {
        DexNameError::Canonical
    } else if !name.bytes().all(|b| b.is_ascii_lowercase()) {
        DexNameError::LowerCase
    } else {
        return;
    };
    *slot = dex_name_error(kind);
}

/// Node #115 `0x446af70..0x446b06e` (already registered by RE-007 logic byte matches); kept here
/// because the functions below call it through the GOT exactly as the target does.
pub fn get_by_name<'a>(chs: &'a Clearinghouses, name: &str) -> Result<&'a Clearinghouse, L1Err> {
    if name.is_empty() {
        return Ok(chs.0.get(0).ok_or(L1Err::UnknownPdi).unwrap());
    }
    for ch in &chs.0 {
        if 0i64.overflowing_sub(ch.kind_niche).1 {
            continue;
        }
        if ch.schema.name == name {
            return Ok(ch);
        }
    }
    Err(L1Err::UnknownPdi)
}

/// Node #115 `0x446aef0..0x446af68`: clearinghouse of a `dex:COIN` name; a name without `:`
/// selects the first clearinghouse through the empty DEX name.
#[inline(never)]
pub fn get_by_coin<'a>(chs: &'a Clearinghouses, coin: &str) -> Result<&'a Clearinghouse, L1Err> {
    let dex = coin.split_once(':').map(|(dex, _)| dex).unwrap_or("");
    get_by_name(chs, dex)
}

static FORCED: LazyLock<Vec<u8>> = LazyLock::new(lazy_init);

/// Node #115 `0x446b170..0x446b2e5`: a deployer address that already owns a live HIP-3 DEX row is
/// rejected with the 26-byte message at `.rodata 0x7d23a5`.
#[inline(never)]
pub fn check_one_dex_per_deployer(chs: &Clearinghouses, deployer: &[u8; 20]) -> Result<(), L1Err> {
    if chs.0.iter().any(|ch| ch.deployer() == Some(*deployer)) {
        LazyLock::force(&FORCED);
        return Err(L1Err::Msg("can deploy at most one DEX".to_string()));
    }
    Ok(())
}

/// Second `str::find(char)` user: keeps `CharSearcher::next_match` out of line, as in the target.
#[inline(never)]
pub fn colon_position(s: &str) -> Option<usize> {
    s.find(':')
}
