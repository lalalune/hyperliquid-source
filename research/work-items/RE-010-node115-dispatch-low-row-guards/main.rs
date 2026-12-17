#![forbid(unsafe_code)]
use classifier::{
    dexes::Dexes,
    err::L1Err,
    meta::SpotMeta,
    resolve::{asset_46aac00, Asset},
};
use std::collections::BTreeSet;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Market {
    Perp(u64),
    Spot(u64),
}
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Dex(u64),
    Market(Market),
    Token(u64),
    Outcome,
    Explicit(bool),
}
pub type Keys = Result<BTreeSet<Key>, L1Err>;
#[repr(C)]
pub struct Context<const N: usize> {
    pre: [u8; 0x90],
    spot: SpotMeta,
    rest: [u8; N],
    dexes: Dexes,
}
const SHORT: usize = 0x7c0 - 0x90 - size_of::<SpotMeta>();
const LONG: usize = 0x1330 - 0x90 - size_of::<SpotMeta>();

impl<const N: usize> Context<N> {
    fn key(&self, id: u32) -> Result<Key, L1Err> {
        Ok(Key::Market(
            match asset_46aac00(id, &self.dexes, &self.spot)? {
                Asset::Spot(n) => Market::Spot(n),
                Asset::Perp(n) => Market::Perp(n),
            },
        ))
    }
}

#[inline(never)]
fn batch<const N: usize>(rows: &Vec<[u64; 10]>, ctx: &Context<N>) -> Keys {
    if rows.len().min(10001) == 10001 {
        return Err(L1Err::TooMany(std::ptr::from_ref(rows).cast()));
    }
    batch_keys(rows, ctx).collect()
}
#[inline(never)]
fn cloid<const N: usize>(rows: &Vec<[u32; 5]>, ctx: &Context<N>) -> Keys {
    if rows.len().min(10001) == 10001 {
        return Err(L1Err::TooMany(std::ptr::from_ref(rows).cast()));
    }
    cancel_keys(rows, ctx).collect()
}
fn batch_keys<'a, const N: usize>(
    rows: &'a [[u64; 10]],
    ctx: &'a Context<N>,
) -> impl Iterator<Item = Result<Key, L1Err>> + 'a {
    rows.iter().map(move |r| ctx.key(r[7] as u32))
}
fn cancel_keys<'a, const N: usize>(
    rows: &'a [[u32; 5]],
    ctx: &'a Context<N>,
) -> impl Iterator<Item = Result<Key, L1Err>> + 'a {
    rows.iter().map(move |r| ctx.key(r[4]))
}
#[inline(never)]
// A second use of each fallible iterator keeps try_process outlined.
// These reachability roots are harness-only, following selection-collectors.
fn extra<const N: usize>(a: &[[u64; 10]], b: &[[u32; 5]], ctx: &Context<N>) -> (Keys, Keys) {
    (batch_keys(a, ctx).collect(), cancel_keys(b, ctx).collect())
}
#[inline(never)]
fn mix(set: BTreeSet<Key>) -> u64 {
    set.into_iter()
        .fold(0, |n, k| if let Key::Dex(d) = k { n ^ d } else { n })
}
#[inline(never)]
fn release(set: BTreeSet<Key>) {
    drop(set)
}
fn main() {
    std::hint::black_box([
        extra::<SHORT> as *const (),
        extra::<LONG> as *const (),
        mix as *const (),
        release as *const (),
    ]);
    std::hint::black_box([
        batch::<SHORT> as *const (),
        batch::<LONG> as *const (),
        cloid::<SHORT> as *const (),
        cloid::<LONG> as *const (),
    ]);
    classifier::err::anchor();
    classifier::resolve::anchor();
    classifier::meta::anchor();
}

#[cfg(test)]
mod tests {
    use super::*;
    use classifier::{dexes::Dex, meta::Outcomes};

    fn exercise<const N: usize>() {
        let ctx = Context {
            pre: [0; 0x90],
            rest: [0; N],
            spot: SpotMeta {
                spot_infos: vec![],
                token_infos: vec![],
                pad30: [0; 3],
                outcomes: Outcomes([0; 9]),
            },
            dexes: Dexes(vec![Dex {
                infos: vec![[0; 10]; 2],
                pad18: [0; 159],
            }]),
        };
        assert!(batch(&vec![], &ctx).unwrap().is_empty());
        assert!(cloid(&vec![], &ctx).unwrap().is_empty());
        let mut changes = vec![[0u64; 10]; 10000];
        let mut cancels = vec![[0u32; 5]; 10000];
        let zero = BTreeSet::from([Key::Market(Market::Perp(0))]);
        assert_eq!(batch(&changes, &ctx).unwrap(), zero);
        assert_eq!(cloid(&cancels, &ctx).unwrap(), zero);
        changes[0][7] = 3;
        cancels[0][4] = 5;
        assert!(matches!(batch(&changes, &ctx), Err(L1Err::UnknownAsset(3))));
        assert!(matches!(cloid(&cancels, &ctx), Err(L1Err::UnknownAsset(5))));
        changes.push([0; 10]);
        cancels.push([0; 5]);
        assert!(
            matches!(batch(&changes,&ctx),Err(L1Err::TooMany(p)) if p==std::ptr::from_ref(&changes).cast())
        );
        assert!(
            matches!(cloid(&cancels,&ctx),Err(L1Err::TooMany(p)) if p==std::ptr::from_ref(&cancels).cast())
        );
    }
    #[test]
    fn short_layout() {
        assert_eq!(std::mem::offset_of!(Context<SHORT>, dexes), 0x7c0);
        exercise::<SHORT>();
    }
    #[test]
    fn long_layout() {
        assert_eq!(std::mem::offset_of!(Context<LONG>, dexes), 0x1330);
        exercise::<LONG>();
    }
}
