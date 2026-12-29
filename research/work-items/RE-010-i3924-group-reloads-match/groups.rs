//! RE-010 #3924. Liquidation group selectors (0x523f7f0 timed, 0x523ff20 recording) on node #115.
#![forbid(unsafe_code)]
use opaque::{dexes::Dexes, err::L1Err, meta::SpotMeta, resolve::Asset};
use std::{collections::BTreeSet, mem::MaybeUninit, ptr::from_ref};

use opaque::resolve::asset_46aac00;

#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;

#[cfg(timed)]
const DEX: usize = 0x7c0;
#[cfg(recording)]
const DEX: usize = 0x1330;

#[repr(C)]
pub struct Context {
    pre: [u8; 0x90],
    spot: SpotMeta,
    rest: [u8; DEX - 0x90 - size_of::<SpotMeta>()],
    dexes: Dexes,
}

type Address = [u8; 20];
type Assets = BTreeSet<u32>;
type Groups = BTreeSet<u64>;
type Out = Result<Option<Groups>, L1Err>;

pub enum Request {
    Cross(Option<l1_map::L1Map<Address, Assets>>),
    Isolated(u32),
}

#[repr(C)]
struct State<I> {
    prev: [MaybeUninit<*const ()>; 2],
    iter: I,
}

impl<I: Iterator> State<I> {
    fn next_item(&mut self) -> Option<I::Item> {
        self.iter.next()
    }
}

#[inline(never)]
pub fn liquidate(req: &Request, ctx: &Context) -> Out {
    let mut groups = Groups::new();
    match req {
        Request::Isolated(id) => match asset_46aac00(*id, &ctx.dexes, &ctx.spot)? {
            Asset::Spot(_) => return Err(L1Err::Spot),
            Asset::Perp(n) => {
                groups.insert(n / 10_000);
            }
        },
        Request::Cross(None) => {}
        Request::Cross(Some(rows)) => {
            if rows.len() > 10_000 {
                return Err(L1Err::TooMany(MaybeUninit::new(from_ref(req).cast())));
            }
            // No initialized pointer is observable before the first accepted row.
            // Holding the previous-row slot alongside the iterator in `State` with a
            // provably-zero index (`BTreeSet<u32>::len()` is strictly below `isize::MAX`)
            // delays SROA promotion of the slot until after `L1Map::Iter` sub-fields,
            // matching the outer loop-header PHI order and `+0x5f0..+0x5fa` reload order.
            let mut st = State {
                prev: [MaybeUninit::uninit(); 2],
                iter: rows.iter(),
            };
            while let Some((_, assets)) = st.next_item() {
                let slot = (assets.len() >= isize::MAX as usize) as usize;
                #[cfg(not(control_gt))]
                if !(assets.len() <= 10_000) {
                    return Err(L1Err::TooMany(st.prev[slot]));
                }
                #[cfg(control_gt)]
                if assets.len() > 10_000 {
                    return Err(L1Err::TooMany(st.prev[slot]));
                }
                st.prev[slot].write(from_ref(assets).cast());
                for &id in assets {
                    match asset_46aac00(id, &ctx.dexes, &ctx.spot)? {
                        Asset::Spot(_) => return Err(L1Err::Spot),
                        Asset::Perp(n) => {
                            groups.insert(n / 10_000);
                        }
                    }
                }
            }
        }
    }
    Ok(Some(groups))
}

fn main() {
    std::hint::black_box([liquidate as *const ()]);
}
