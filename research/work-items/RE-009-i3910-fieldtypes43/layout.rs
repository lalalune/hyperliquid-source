// MIT. A Rust layout hypothesis, without repr attributes or offset directives.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::mem::{align_of, offset_of, size_of};
use std::num::NonZeroU64;

// Only outer carriers matter here. Keys and values live in allocations.
enum Ordered<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
type Timestamp = chrono::DateTime<chrono::Utc>;
struct RawTime(i32, u32, u32);
struct Duration(f64);
struct ScaledVlm(u64);
struct UsdcNtli(i64);
struct UsdcNtl(u64);
struct BackstopLiquidator {
    e: Option<Duration>,
    er: [usize; 9], // opaque index carrier, 72 bytes
}
struct Reserves {
    u: bool,
    p: u64,
    t: Ordered<usize, [u64; 22]>,
}
struct BucketGuard {
    last_bucket: u64,
    bucket_millis: NonZeroU64,
}
struct BucketLimits {
    n: usize,
    m: NonZeroU64,
}
struct BucketCounter<T = Timestamp> {
    n: usize,
    t: T,
}
struct BolePool<B, I, F, M, G, T = Timestamp> {
    dp: B,
    du: B,
    o: B,
    os: B,
    pmmt: I,
    pmmu: I,
    e: B,
    pmv: ScaledVlm,
    pma: UsdcNtli,
    r: Reserves,
    p: F,
    n: F,
    b: BackstopLiquidator,
    bog: G,
    pmdl: BucketLimits,
    pml: BucketLimits,
    uobc: BucketCounter<T>,
    ubgl: BucketLimits,
    ubul: BucketLimits,
    bwo: B,
    mbs: M,
    u: Ordered<[u8; 20], [u64; 7]>,
}
macro_rules! record {
    ($id:ident,$type:ty,$($field:ident),+) => {
        #[no_mangle]
        pub static $id: &[usize] = &[size_of::<$type>(), align_of::<$type>(), $(offset_of!($type,$field)),+];
    };
}
macro_rules! pool {
    ($id:ident,$t:ty) => {
        record!($id,$t,dp,du,o,os,pmmt,pmmu,e,pmv,pma,r,p,n,b,bog,pmdl,pml,uobc,ubgl,ubul,bwo,mbs,u);
    };
}
pool!(RAW_TIME, BolePool<bool,usize,f64,UsdcNtl,BucketGuard,RawTime>);
pool!(TYPED, BolePool<bool,usize,f64,UsdcNtl,BucketGuard>);
pool!(SAME, BolePool<bool,u64,u64,u64,BucketLimits>);
pool!(BYTES, BolePool<u8,usize,f64,UsdcNtl,BucketGuard>);
pool!(TAGGED, BolePool<bool,usize,Option<f64>,Option<UsdcNtl>,BucketGuard>);
pool!(PLAIN, BolePool<bool,usize,f64,UsdcNtl,(u64,u64)>);
record!(GUARD,BucketGuard,last_bucket,bucket_millis);
record!(LIMIT,BucketLimits,n,m);
record!(COUNTER,BucketCounter,n,t);
record!(BACKSTOP,BackstopLiquidator,e,er);
record!(RESERVES,Reserves,u,p,t);
