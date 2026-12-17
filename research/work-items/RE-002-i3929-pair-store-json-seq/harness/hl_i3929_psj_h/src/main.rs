#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]
include!("../../common.rs");
include!("../../compact.rs");

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 { return; }
    keys(); compact();
    black_box(diversify_growth(args.len()));
    run_pair::<A8<1>, DU64<5316>>();
    run_pair::<TStr<317>, DU64<5317>>();
    run_pair::<TU64<318>, DU64<5318>>();
    run_pair::<A8<1>, DI64<5319>>();
    run_pair::<TStr<320>, DI64<5320>>();
    run_pair::<TU64<321>, DI64<5321>>();
    run_pair::<A8<1>, DU32<5322>>();
    run_pair::<TStr<323>, DU32<5323>>();
    run_pair::<TU64<324>, DU32<5324>>();
    run_pair::<A8<1>, DU8<5325>>();
    run_pair::<TStr<326>, DU8<5326>>();
    run_pair::<TU64<327>, DU8<5327>>();
    run_pair::<A8<1>, DBool<5328>>();
    run_pair::<TStr<329>, DBool<5329>>();
    run_pair::<TU64<330>, DBool<5330>>();
    run_pair::<A8<1>, Option<DI64<5331>>>();
    run_pair::<TStr<332>, Option<DI64<5332>>>();
    run_pair::<TU64<333>, Option<DI64<5333>>>();
    run_pair::<TU64<334>, Option<Nv<0>>>();
    run_pair::<TU64<335>, Option<Nv<1>>>();
    run_pair::<TU64<336>, Option<Nv<2>>>();
    run_pair::<TU64<337>, Option<Nv<3>>>();
    run_pair::<TU64<338>, Option<Nv<4>>>();
    run_pair::<TU64<339>, Option<Nv<5>>>();
    run_pair::<TU64<340>, Option<Nv<6>>>();
    run_pair::<TU64<341>, Option<Nv<7>>>();
    run_pair::<TU64<342>, Option<Nv<8>>>();
    run_pair::<T160<343>, SeqOf<BTreeMap<u32, u32>>>();
    run_pair::<TU64<344>, SeqOf<BTreeMap<u32, u32>>>();
    run_pair::<T160<345>, SeqOf<BTreeMap<u32, u64>>>();
    run_pair::<TU64<346>, SeqOf<BTreeMap<u32, u64>>>();
    run_pair::<T160<347>, SeqOf<BTreeSet<u64>>>();
    run_pair::<TU64<348>, SeqOf<BTreeSet<u64>>>();
    run_pair::<T160<349>, Option<u64>>();
    run_pair::<TU64<350>, Option<u64>>();
    run_pair::<T160<351>, Option<Box<u64>>>();
    run_pair::<TU64<352>, Option<Box<u64>>>();
    run_pair::<T160<353>, Option<u8>>();
    run_pair::<TU64<354>, Option<u8>>();
    run_pair::<A8<1>, SeqOf<BTreeMap<u32, u32>>>();
    run_pair::<A8<1>, SeqOf<BTreeSet<u32>>>();
}
