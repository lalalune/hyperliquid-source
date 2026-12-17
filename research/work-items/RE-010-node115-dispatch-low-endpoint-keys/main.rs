//! RE-010 #3924. Standalone SendAsset and AgentSendAsset admission key selection.
//! Key types and collector follow src/action-dispatch/{checks,transfers}.rs.
#![forbid(unsafe_code)]
use std::collections::BTreeSet;
use std::hint::black_box;
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}

/// Declaration order matters for error precedence. The insertion comparator
/// at 0x243d590 orders the 16-byte keys by (outer kind, inner kind, payload).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AdmissionKey {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    /// Tag 6. The second check uses the inverse of the payload bit.
    Explicit(bool),
}

pub type Selection = BTreeSet<AdmissionKey>;

use transfer::keys;
mod transfer {
    use super::*;
    pub(crate) fn keys(token: usize, from: Option<usize>, to: Option<usize>) -> Selection {
        let endpoints = std::iter::once(from).chain(std::iter::once(to));
        std::iter::once(AdmissionKey::Token(token))
            .chain(endpoints.filter_map(|dex| dex.map(AdmissionKey::Dex)))
            .collect()
    }
}
use lookup::{token_index, Spot};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Context {
    prefix: [u8; 0x90],
    spot: Spot,
    between: [u8; 0x7c0 - 0x90 - size_of::<Spot>()],
    dexes: Dexes,
    padding: [u8; 0x42ac - 0x7c0 - size_of::<Dexes>()],
    disabled: bool,
}
use venue::{Dexes, Error};
pub fn lookup_name(ex: &Context, name: &str) -> Result<usize, Error> {
    if ex.disabled {
        Err(Error::Disabled)
    } else {
        token_index(name, &ex.spot).ok_or_else(|| Error::Unknown(name.to_owned()))
    }
}
#[inline(never)]
pub fn endpoint_keys(ex: &Context, from: &str, to: &str, token: &str) -> Result<Selection, Error> {
    let from = venue::by_name(&ex.dexes, from)?;
    let to = venue::by_name(&ex.dexes, to)?;
    let token = lookup_name(ex, token)?;
    Ok(keys(token, from, to))
}
fn main() {
    black_box(endpoint_keys as *const ());
    black_box(keys as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> Context {
        Context {
            prefix: [0; 0x90],
            spot: Spot::default(),
            between: [0; 0x7c0 - 0x90 - size_of::<Spot>()],
            dexes: Dexes(vec![("root".into(), 0), ("demo".into(), 5)]),
            padding: [0; 0x42ac - 0x7c0 - size_of::<Dexes>()],
            disabled: false,
        }
    }
    #[test]
    fn endpoints_before_token_checks() {
        let mut ctx = context();
        ctx.disabled = true;
        for (from, to) in [("invalid", "spot"), ("spot", "invalid")] {
            assert!(matches!(
                endpoint_keys(&ctx, from, to, "bad"),
                Err(Error::UnknownDex)
            ));
        }
        assert!(matches!(
            endpoint_keys(&ctx, "spot", "demo", "bad"),
            Err(Error::Disabled)
        ));
        ctx.disabled = false;
        for token in ["", "bad"] {
            assert!(
                matches!(endpoint_keys(&ctx,"spot","demo",token),Err(Error::Unknown(s)) if s==token)
            );
        }
    }
    #[test]
    fn sorted_distinct_keys() {
        use AdmissionKey::{Dex, Token};
        let ctx = context();
        for (from, to, keys) in [
            ("spot", "spot", vec![Token(0)]),
            ("demo", "spot", vec![Dex(5), Token(0)]),
            ("demo", "demo", vec![Dex(5), Token(0)]),
            ("demo", "", vec![Dex(0), Dex(5), Token(0)]),
        ] {
            let actual = endpoint_keys(&ctx, from, to, "USDC").unwrap();
            assert_eq!(actual.into_iter().collect::<Vec<_>>(), keys);
        }
    }
}
