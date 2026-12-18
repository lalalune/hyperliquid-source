//! RE-010 #3924. SpotSend admission key selection, recording-router copy (0x59d9bb0).
//! Same source as RE-010-node115-dispatch-low-spot-keys (0x245b8c0); only the context
//! layout differs: the disabled flag sits 0xb70 bytes later, as in the recording router state.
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

/// 0x42ac in the direct router context plus the recording layout shift of 0xb70.
const DISABLED: usize = 0x42ac + 0xb70;
#[repr(C)]
pub struct Context {
    prefix: [u8; 0x90],
    spot: Spot,
    padding: [u8; DISABLED - 0x90 - size_of::<Spot>()],
    disabled: bool,
}
#[repr(C)]
pub struct Transfer {
    to: String,
    name: String,
    amount: String,
    time: u64,
}
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    First = 0,
    Unknown(String) = 0x107,
    Disabled = 0x108,
    TooLong(*const String) = 0x158,
    Other([u128; 6]) = 0x1a1,
}
use lookup_impl::lookup_name;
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
pub fn spot_keys(a: &Transfer, ex: &Context) -> Result<Selection, Error> {
    if a.name.len().min(101) == 101 {
        return Err(Error::TooLong(&a.name));
    }
    let id = lookup_name(ex, &a.name)?;
    Ok(keys(id, None, None))
}
fn main() {
    black_box(spot_keys as *const ());
    black_box(keys as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> Context {
        Context {
            prefix: [0; 0x90],
            spot: Spot::default(),
            padding: [0; DISABLED - 0x90 - size_of::<Spot>()],
            disabled: false,
        }
    }
    fn send(name: &str) -> Transfer {
        Transfer {
            to: String::new(),
            name: name.into(),
            amount: String::new(),
            time: 0,
        }
    }
    #[test]
    fn layout_and_precedence() {
        assert_eq!(std::mem::offset_of!(Transfer, name), 24);
        assert_eq!(std::mem::offset_of!(Context, spot), 0x90);
        assert_eq!(std::mem::offset_of!(Context, disabled), 0x4e1c);
        assert_eq!(size_of::<Result<Selection, Error>>(), 112);
        let mut ctx = context();
        ctx.disabled = true;
        let mut a = send(&"é".repeat(50));
        assert!(matches!(spot_keys(&a, &ctx), Err(Error::Disabled)));
        a.name.push('x');
        assert!(matches!(spot_keys(&a,&ctx),Err(Error::TooLong(p)) if std::ptr::eq(p,&a.name)));
    }
    #[test]
    fn owned_unknown_name() {
        let ctx = context();
        for name in [String::new(), "x".repeat(100)] {
            let a = send(&name);
            let Error::Unknown(text) = spot_keys(&a, &ctx).unwrap_err() else {
                panic!()
            };
            if !text.is_empty() {
                assert_ne!(text.as_ptr(), a.name.as_ptr());
            }
            drop(a);
            assert_eq!(text, name);
        }
    }
    #[test]
    fn token_only() {
        let mut ctx = context();
        ctx.spot.outcomes.insert(4, [8, 9]);
        ctx.spot.ordinary.insert([0xab; 16], ("A".into(), 6));
        for (name, id) in [
            ("USDC", 0),
            ("PURR", 1),
            ("outcomeToken41", 9),
            ("A:0xabababababababababababababababab", 6),
        ] {
            assert_eq!(
                spot_keys(&send(name), &ctx).unwrap(),
                BTreeSet::from([AdmissionKey::Token(id)])
            );
        }
        for name in [
            "outcomeToken041",
            "outcomeToken42",
            "B:0xabababababababababababababababab",
            "A::",
        ] {
            assert!(matches!(
                spot_keys(&send(name), &ctx),
                Err(Error::Unknown(_))
            ));
        }
    }
}
