mod other;
use l1::User;
use l1::exchange::Exchange;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn run<P>(x: usize) {
    let e = unsafe { &mut *(std::hint::black_box(x) as *mut Exchange<P>) };
    let u: User = User(std::hint::black_box([1; 20]));
    println!("{}", e.enable_freeze(x).is_ok());
    println!("{}", e.leads_to(&u, &User(std::hint::black_box([3; 20]))));
    other::run(e, x);
}

macro_rules! at { ($($t:ty, $f:tt => $x:expr;)*) => { $(const _: [(); $x] = [(); std::mem::offset_of!($t, $f)];)* } }
type A = Exchange<[u64; 0]>;
at! {
    A, spot => 0x80;
    A, perps => 0x7c0;
    A, links => 0xa18;
    A, kind => 0xb9a;
    A, books => 0x3ad8;
    A, more => 0x4038;
    l1::spot_meta::SpotMeta, scales => 0x288;
    l1::spot_meta::SpotMeta, flags => 0x2e8;
    l1::spot_meta::SpotMeta, more => 0x328;
    l1::spot_clearinghouse::SpotClearinghouse, users => 0x370;
    l1::spot_clearinghouse::SpotClearinghouse, genesis => 0x510;
    l1::spot_meta::TokenInfo, deployer => 0x142;
}
const _: [(); 0x510] = [(); size_of::<l1::exchange::PerpDex>()];
const _: [(); 0x158] = [(); size_of::<l1::spot_meta::TokenInfo>()];

fn main() {
    let x = std::env::args().count();
    if x == 3 {
        run::<[u64; 0]>(std::hint::black_box(x))
    } else {
        run::<[u64; 0x16e]>(std::hint::black_box(x))
    }
}
