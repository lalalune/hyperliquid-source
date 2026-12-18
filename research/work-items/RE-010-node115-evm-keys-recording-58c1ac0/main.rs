//! RE-010 #3924. Recording copy of the SendToEvmWithData admission key selector (0x58c1ac0).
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
    pub(crate) fn keys(token: usize, dex: Option<usize>) -> Selection {
        std::iter::once(AdmissionKey::Token(token))
            .chain(
                std::iter::once(dex)
                    .chain(None)
                    .filter_map(|d| d.map(AdmissionKey::Dex)),
            )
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
    between: [u8; 0x1330 - 0x90 - size_of::<Spot>()],
    dexes: Dexes,
    padding: [u8; 0x4e1c - 0x1330 - size_of::<Dexes>()],
    disabled: bool,
}
#[repr(C)]
pub struct Transfer {
    token: String,
    middle: String,
    dex: String,
}
use lookup_impl::lookup_name;
use venue::{Dexes, Error};
mod lookup_impl {
    use super::*;
    pub fn lookup_name(ex: &Context, name: &str) -> Result<usize, Error> {
        if ex.disabled {
            Err(Error::Disabled)
        } else {
            token_index(name, &ex.spot).ok_or_else(|| Error::Unknown(name.to_owned()))
        }
    }
}
#[inline(never)]
pub fn evm_keys(a: &Transfer, ex: &Context) -> Result<Selection, Error> {
    if a.token.len().min(101) == 101 {
        return Err(Error::TooLong(&a.token));
    }
    let id = lookup_name(ex, &a.token)?;
    if a.dex.len().min(101) == 101 {
        return Err(Error::TooLong(&a.dex));
    }
    let dex = venue::by_name(&ex.dexes, &a.dex)?;
    Ok(keys(id, dex))
}
fn main() {
    black_box(evm_keys as *const ());
    black_box(keys as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> Context {
        Context {
            prefix: [0; 0x90],
            spot: Spot::default(),
            between: [0; 0x1330 - 0x90 - size_of::<Spot>()],
            dexes: Dexes(vec![("root".into(), 0), ("test".into(), 7)]),
            padding: [0; 0x4e1c - 0x1330 - size_of::<Dexes>()],
            disabled: false,
        }
    }
    fn send(token: &str, dex: &str) -> Transfer {
        Transfer {
            token: token.into(),
            middle: String::new(),
            dex: dex.into(),
        }
    }
    #[test]
    fn layout_and_guard_order() {
        assert_eq!(std::mem::offset_of!(Transfer, dex), 48);
        assert_eq!(std::mem::offset_of!(Context, spot), 0x90);
        assert_eq!(std::mem::offset_of!(Context, dexes), 0x1330);
        assert_eq!(std::mem::offset_of!(Context, disabled), 0x4e1c);
        assert_eq!(size_of::<Result<Selection, Error>>(), 112);
        let mut ctx = context();
        ctx.disabled = true;
        let long = "a".repeat(101);
        let mut a = send(&long, &long);
        assert!(matches!(evm_keys(&a,&ctx),Err(Error::TooLong(p)) if std::ptr::eq(p,&a.token)));
        a.token.pop();
        assert!(matches!(evm_keys(&a, &ctx), Err(Error::Disabled)));
        ctx.disabled = false;
        assert!(
            matches!(evm_keys(&a,&ctx),Err(Error::Unknown(s)) if s==a.token && s.as_ptr()!=a.token.as_ptr())
        );
        a.token = "PURR".into();
        assert!(matches!(evm_keys(&a,&ctx),Err(Error::TooLong(p)) if std::ptr::eq(p,&a.dex)));
        a.dex.pop();
        assert!(matches!(evm_keys(&a, &ctx), Err(Error::UnknownDex)));
    }
    #[test]
    fn projection_of_optional_venue() {
        use AdmissionKey::{Dex, Token};
        let ctx = context();
        for (name, expected) in [
            ("spot", vec![Token(1)]),
            ("", vec![Dex(0), Token(1)]),
            ("test", vec![Dex(7), Token(1)]),
        ] {
            let keys = evm_keys(&send("PURR", name), &ctx).unwrap();
            assert_eq!(keys.into_iter().collect::<Vec<_>>(), expected);
        }
        assert!(matches!(
            evm_keys(&send("PURR", "Spot"), &ctx),
            Err(Error::UnknownDex)
        ));
    }
}
