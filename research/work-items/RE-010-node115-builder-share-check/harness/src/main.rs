mod builder;
mod more;
mod users;
use errm::Error;
use std::collections::*;
use std::hint::black_box;
// Build device: filler functions. rustc places a method in the codegen unit of the module of its self type.
macro_rules! steps {
    ($w:ident 0) => { for i in 0..16 { $w[i] = $w[i].wrapping_mul($w[(i + 7) & 15] | 1).rotate_left(i as u32) ^ $w[(i + 3) & 15]; } };
    ($w:ident 1) => { steps!($w 0); steps!($w 0); steps!($w 0); steps!($w 0); };
    ($w:ident 2) => { steps!($w 1); steps!($w 1); steps!($w 1); steps!($w 1); };
    ($w:ident 3) => { steps!($w 2); steps!($w 2); steps!($w 2); steps!($w 2); };
}
trait Weight {
    #[inline(never)]
    fn weigh<const K: u64>(w: &mut [u64; 16]) { w[0] ^= K; steps!(w 3); }
}
macro_rules! weights { ($($t:ty),*) => { $(impl Weight for $t {})* }; }
weights!(btree_map::OccupiedEntry<'static, u8, u8>, BTreeSet<u8>, BTreeMap<u8, u8>, Error, builder::BuilderShare, users::User, Option<u8>);
macro_rules! fill { ($t:ty) => { black_box::<&[fn(&mut [u64; 16])]>(&[<$t as Weight>::weigh::<0>, <$t as Weight>::weigh::<1>, <$t as Weight>::weigh::<2>, <$t as Weight>::weigh::<3>, <$t as Weight>::weigh::<4>]) }; }
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    #[cfg(went)]
    fill!(btree_map::OccupiedEntry<'static, u8, u8>);
    #[cfg(wset)]
    fill!(BTreeSet<u8>);
    #[cfg(wmap)]
    fill!(BTreeMap<u8, u8>);
    #[cfg(werr)]
    fill!(Error);
    #[cfg(wbld)]
    fill!(builder::BuilderShare);
    #[cfg(wusr)]
    fill!(users::User);
    #[cfg(wopt)]
    fill!(Option<u8>);
    let exchange = black_box(users::Exchange { rows: 1 });
    let shares: Vec<builder::BuilderShare> = black_box(Vec::new());
    let r: Result<(), Error> = builder::check_shares(black_box(users::User([0; 20])), &shares, &exchange);
    black_box(&r);
    #[cfg(ui)]
    black_box(more::insert as fn(&mut BTreeSet<users::User>, users::User) -> bool);
    #[cfg(ur)]
    black_box(more::replace as fn(&mut BTreeSet<users::User>, users::User) -> Option<users::User>);
    #[cfg(ut)]
    black_box(more::take as fn(BTreeSet<users::User>) -> u64);
    #[cfg(us)]
    black_box(more::end_set as fn(BTreeSet<users::User>));
    #[cfg(ue)]
    black_box(more::end_error as fn(Error));
    #[cfg(uf)]
    black_box(more::end_error_place as fn() -> unsafe fn(*mut Error));
}
