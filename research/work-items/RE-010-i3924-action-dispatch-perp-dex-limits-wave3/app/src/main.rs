#![forbid(unsafe_code)]
#![allow(dead_code)]

use ext::{DispatchError, Exchange, PerpDex, Unval};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub struct LiveAux(pub [u8; 0xb70]);

/// Clean-room reconstruction of node #115's generic PerpDex scalar limit setter
/// called from `l1/src/action/vote_global.rs` across both `Exchange<NoopAux>` and
/// `Exchange<LiveAux>` (12 FDEs, 605 B each = 7,260 B, 100.00% raw-equal).
#[inline(never)]
fn apply_limit_1<A, G, F>(
    dex: Option<Unval<String>>,
    ex: &mut Exchange<A>,
    v: u64,
    global_field: G,
    dex_field: F,
) -> Result<(), DispatchError>
where
    G: FnOnce(&mut Exchange<A>) -> &mut u64,
    F: Fn(&mut PerpDex) -> &mut u64,
{
    match dex {
        None => {
            *global_field(ex) = v;
            for pd in &mut ex.perp_dexs.0 {
                if pd.opt_name.is_some() {
                    let slot = dex_field(pd);
                    *slot = v.max(*slot);
                }
            }
        }
        Some(name) => {
            let name = name.validate()?;
            let pd = ex.perp_dexs.get_mut_by_name(&name)?;
            if pd.opt_name.is_none() {
                return Err(DispatchError::Err156);
            }
            *dex_field(pd) = v;
        }
    }
    Ok(())
}

#[inline(never)]
pub fn d_noop_470(
    d: Option<Unval<String>>,
    e: &mut Exchange<()>,
    v: u64,
) -> Result<(), DispatchError> {
    apply_limit_1(d, e, v, |ex| &mut ex.f41a8, |pd| &mut pd.f470)
}

#[inline(never)]
pub fn d_noop_478(
    d: Option<Unval<String>>,
    e: &mut Exchange<()>,
    v: u64,
) -> Result<(), DispatchError> {
    apply_limit_1(d, e, v, |ex| &mut ex.f41b0, |pd| &mut pd.f478)
}

#[inline(never)]
pub fn d_noop_480(
    d: Option<Unval<String>>,
    e: &mut Exchange<()>,
    v: u64,
) -> Result<(), DispatchError> {
    apply_limit_1(d, e, v, |ex| &mut ex.f41b8, |pd| &mut pd.f480)
}

#[inline(never)]
pub fn d_noop_498(
    d: Option<Unval<String>>,
    e: &mut Exchange<()>,
    v: u64,
) -> Result<(), DispatchError> {
    apply_limit_1(d, e, v, |ex| &mut ex.f41d0, |pd| &mut pd.f498)
}

#[inline(never)]
pub fn d_live_470(
    d: Option<Unval<String>>,
    e: &mut Exchange<LiveAux>,
    v: u64,
) -> Result<(), DispatchError> {
    apply_limit_1(d, e, v, |ex| &mut ex.f41a8, |pd| &mut pd.f470)
}

#[inline(never)]
pub fn d_live_478(
    d: Option<Unval<String>>,
    e: &mut Exchange<LiveAux>,
    v: u64,
) -> Result<(), DispatchError> {
    apply_limit_1(d, e, v, |ex| &mut ex.f41b0, |pd| &mut pd.f478)
}

#[inline(never)]
pub fn d_live_480(
    d: Option<Unval<String>>,
    e: &mut Exchange<LiveAux>,
    v: u64,
) -> Result<(), DispatchError> {
    apply_limit_1(d, e, v, |ex| &mut ex.f41b8, |pd| &mut pd.f480)
}

#[inline(never)]
pub fn d_live_498(
    d: Option<Unval<String>>,
    e: &mut Exchange<LiveAux>,
    v: u64,
) -> Result<(), DispatchError> {
    apply_limit_1(d, e, v, |ex| &mut ex.f41d0, |pd| &mut pd.f498)
}

fn main() {
    black_box(
        d_noop_470 as fn(Option<Unval<String>>, &mut Exchange<()>, u64) -> Result<(), DispatchError>,
    );
    black_box(
        d_noop_478 as fn(Option<Unval<String>>, &mut Exchange<()>, u64) -> Result<(), DispatchError>,
    );
    black_box(
        d_noop_480 as fn(Option<Unval<String>>, &mut Exchange<()>, u64) -> Result<(), DispatchError>,
    );
    black_box(
        d_noop_498 as fn(Option<Unval<String>>, &mut Exchange<()>, u64) -> Result<(), DispatchError>,
    );
    black_box(
        d_live_470
            as fn(Option<Unval<String>>, &mut Exchange<LiveAux>, u64) -> Result<(), DispatchError>,
    );
    black_box(
        d_live_478
            as fn(Option<Unval<String>>, &mut Exchange<LiveAux>, u64) -> Result<(), DispatchError>,
    );
    black_box(
        d_live_480
            as fn(Option<Unval<String>>, &mut Exchange<LiveAux>, u64) -> Result<(), DispatchError>,
    );
    black_box(
        d_live_498
            as fn(Option<Unval<String>>, &mut Exchange<LiveAux>, u64) -> Result<(), DispatchError>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ext::PerpDexs;
    use std::mem::{offset_of, size_of};

    fn make_exchange() -> Exchange<()> {
        let mut native = PerpDex::new(None);
        native.f498 = 10;
        let mut hip_a = PerpDex::new(Some("dex_a".to_string()));
        hip_a.f498 = 50;
        let mut hip_b = PerpDex::new(Some("dex_b".to_string()));
        hip_b.f498 = 200;
        Exchange {
            _aux: (),
            _pad0: [0u8; 0x7c0],
            perp_dexs: PerpDexs(vec![native, hip_a, hip_b]),
            _pad1: [0u8; 0x39d0],
            f41a8: 0,
            f41b0: 0,
            f41b8: 0,
            f41c0_pair: (0, 0),
            f41d0: 0,
        }
    }

    #[test]
    fn layouts_match_node115_offsets() {
        assert_eq!(size_of::<PerpDex>(), 0x510);
        assert_eq!(offset_of!(PerpDex, opt_name), 0x378);
        assert_eq!(offset_of!(PerpDex, f470), 0x470);
        assert_eq!(offset_of!(PerpDex, f478), 0x478);
        assert_eq!(offset_of!(PerpDex, f480), 0x480);
        assert_eq!(offset_of!(PerpDex, f498), 0x498);
        assert_eq!(offset_of!(Exchange<()>, perp_dexs), 0x7c0);
        assert_eq!(offset_of!(Exchange<()>, f41a8), 0x41a8);
        assert_eq!(offset_of!(Exchange<()>, f41d0), 0x41d0);
        assert_eq!(offset_of!(Exchange<LiveAux>, perp_dexs), 0x1330);
        assert_eq!(offset_of!(Exchange<LiveAux>, f41a8), 0x4d18);
        assert_eq!(offset_of!(Exchange<LiveAux>, f41d0), 0x4d40);
        assert_eq!(size_of::<DispatchError>(), 0x70);
        assert_eq!(size_of::<Result<(), DispatchError>>(), 0x70);
    }

    #[test]
    fn global_update_max_merges_only_named_hip3_dexs() {
        let mut ex = make_exchange();
        assert!(d_noop_498(None, &mut ex, 100).is_ok());
        assert_eq!(ex.f41d0, 100);
        assert_eq!(ex.perp_dexs.0[0].f498, 10); // native dex untouched
        assert_eq!(ex.perp_dexs.0[1].f498, 100); // raised from 50 to 100
        assert_eq!(ex.perp_dexs.0[2].f498, 200); // kept higher 200
    }

    #[test]
    fn named_update_validates_length_rejects_native_and_overwrites_hip3() {
        let mut ex = make_exchange();
        // > 100 bytes rejected with TooLong (0x158)
        let too_long = Unval("a".repeat(101));
        assert!(matches!(
            d_noop_498(Some(too_long), &mut ex, 999),
            Err(DispatchError::TooLong)
        ));
        // Native dex (opt_name == None) rejected with Err156 (0x156)
        assert!(matches!(
            d_noop_498(Some(Unval("__native__".to_string())), &mut ex, 999),
            Err(DispatchError::Err156)
        ));
        // Valid HIP-3 dex overwritten directly (can lower 200 -> 42)
        assert!(d_noop_498(Some(Unval("dex_b".to_string())), &mut ex, 42).is_ok());
        assert_eq!(ex.perp_dexs.0[2].f498, 42);
    }
}
