#![forbid(unsafe_code)]
use classifier::{
    dexes::Dexes,
    err::L1Err,
    meta::SpotMeta,
    resolve::{asset_46aac00, Asset},
};
use std::collections::BTreeSet;
#[cfg(feature = "jemalloc")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Context {
    pre: [u8; 0x90],
    spot: SpotMeta,
    rest: [u8; 0x7c0 - 0x90 - size_of::<SpotMeta>()],
    dexes: Dexes,
}
#[inline(never)]
pub fn asset_scope(id: u32, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    let mut groups = BTreeSet::new();
    match asset_46aac00(id, &ctx.dexes, &ctx.spot)? {
        Asset::Spot(_) => return Err(L1Err::Spot),
        Asset::Perp(n) => {
            groups.insert(n / 10_000);
        }
    }
    Ok(Some(groups))
}
fn main() {
    std::hint::black_box([
        order as *const (),
        batch as *const (),
        cancel as *const (),
        cloid as *const (),
    ]);
    classifier::err::anchor();
    classifier::resolve::anchor();
    classifier::meta::anchor();
    std::hint::black_box(asset_scope as *const ());
}

#[inline(always)]
fn collect_groups<I: Iterator<Item = u32>>(
    ids: impl FnOnce() -> I,
    ctx: &Context,
) -> Result<Option<BTreeSet<u64>>, L1Err> {
    let mut groups = BTreeSet::new();
    for id in ids() {
        match asset_46aac00(id, &ctx.dexes, &ctx.spot)? {
            Asset::Spot(_) => return Err(L1Err::Spot),
            Asset::Perp(n) => {
                groups.insert(n / 10_000);
            }
        }
    }
    Ok(Some(groups))
}

#[inline(never)]
pub fn order(rows: &Vec<[u64; 7]>, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    collect_groups(|| rows.iter().map(|r| r[4] as u32), ctx)
}
#[inline(never)]
pub fn batch(rows: &Vec<[u64; 10]>, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    collect_groups(|| rows.iter().map(|r| r[7] as u32), ctx)
}
#[inline(never)]
pub fn cancel(rows: &Vec<[u64; 2]>, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    if rows.len().min(10_001) == 10_001 {
        return Err(L1Err::TooMany(std::ptr::from_ref(rows).cast()));
    };
    let ids = rows.iter().map(|r| r[1] as u32);
    collect_groups(|| ids, ctx)
}
#[inline(never)]
pub fn cloid(rows: &Vec<[u32; 5]>, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    if rows.len().min(10_001) == 10_001 {
        return Err(L1Err::TooMany(std::ptr::from_ref(rows).cast()));
    };
    let ids = rows.iter().map(|r| r[4]);
    collect_groups(|| ids, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use classifier::{dexes::Dex, meta::Outcomes};

    fn context() -> Context {
        let dex = || Dex {
            infos: vec![[0; 10]; 2],
            pad18: [0; 159],
        };
        Context {
            pre: [0; 0x90],
            rest: [0; 0x7c0 - 0x90 - size_of::<SpotMeta>()],
            spot: SpotMeta {
                spot_infos: vec![],
                token_infos: vec![],
                pad30: [0; 3],
                outcomes: Outcomes([0; 9]),
            },
            dexes: Dexes(vec![dex(), dex()]),
        }
    }

    #[test]
    fn layout_and_group_boundary() {
        assert_eq!(std::mem::offset_of!(Context, dexes), 0x7c0);
        assert_eq!(size_of::<L1Err>(), 112);
        let ctx = context();
        assert_eq!(asset_scope(1, &ctx).unwrap().unwrap(), BTreeSet::from([0]));
        assert_eq!(
            asset_scope(110_000, &ctx).unwrap().unwrap(),
            BTreeSet::from([1])
        );
        assert!(matches!(
            asset_scope(110_002, &ctx),
            Err(L1Err::UnknownAsset(10_002))
        ));
    }

    #[test]
    fn collect_distinct_and_propagate_first_failure() {
        let ctx = context();
        let mut rows = vec![[0; 7]; 3];
        rows[0][4] = 110_000;
        rows[1][4] = 110_001;
        assert_eq!(order(&rows, &ctx).unwrap().unwrap(), BTreeSet::from([0, 1]));
        let mut changes = vec![[0; 10]; 3];
        changes[1][7] = 3;
        changes[2][7] = 5;
        assert!(matches!(batch(&changes, &ctx), Err(L1Err::UnknownAsset(3))));
    }

    #[test]
    fn length_before_asset_errors() {
        let ctx = context();
        assert_eq!(cancel(&vec![], &ctx).unwrap().unwrap(), BTreeSet::new());
        let mut by_id = vec![[0, 2]; 10_000];
        let mut by_cloid = vec![[0, 0, 0, 0, 3]; 10_000];
        assert!(matches!(cancel(&by_id, &ctx), Err(L1Err::UnknownAsset(2))));
        assert!(matches!(
            cloid(&by_cloid, &ctx),
            Err(L1Err::UnknownAsset(3))
        ));
        by_id.push([0; 2]);
        by_cloid.push([0; 5]);
        assert!(
            matches!(cancel(&by_id,&ctx),Err(L1Err::TooMany(p)) if p==std::ptr::from_ref(&by_id).cast())
        );
        assert!(
            matches!(cloid(&by_cloid,&ctx),Err(L1Err::TooMany(p)) if p==std::ptr::from_ref(&by_cloid).cast())
        );
    }
}
