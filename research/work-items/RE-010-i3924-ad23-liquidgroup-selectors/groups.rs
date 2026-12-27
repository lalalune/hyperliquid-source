//! RE-010 #3924. Liquidate group selection on Linux x86-64 node #115.
#![forbid(unsafe_code)]
use opaque::{dexes::Dexes, err::L1Err, meta::SpotMeta, resolve::Asset};
use std::{collections::BTreeSet, convert::Infallible, mem::MaybeUninit, ptr::from_ref};

#[cfg(not(replay))]
use opaque::resolve::asset_46aac00;
#[cfg(replay)]
#[path = "../RE-010-i3924-ad23-liquidgroup/replay.rs"]
mod replay;
#[cfg(replay)]
use replay::asset_46aac00;

#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;

const DEX: usize = 0x7c0;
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
            let mut previous = MaybeUninit::uninit();
            // The fallible cursor shape and value projection affect register allocation.
            // This map always yields a usable iterator.
            let mut cursor = Ok::<_, Infallible>(rows.iter());
            while let Some(assets) = cursor.as_mut().unwrap().find_map(|(_, set)| Some(set)) {
                if assets.len() > 10_000 {
                    return Err(L1Err::TooMany(previous));
                }
                previous.write(from_ref(assets).cast());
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

#[cfg(not(replay))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(replay))]
fn main() {
    std::hint::black_box([liquidate as *const ()]);
}
#[cfg(replay)]
fn main() {
    replay::run()
}
