mod other;
use l1::exchange::Exchange;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn run<P>(x: usize) {
    let e = unsafe { &mut *(std::hint::black_box(x) as *mut Exchange<P>) };
    e.refresh_quotes();
    println!(
        "{}",
        other::set(&mut e.spot.meta.more, x) + other::eat(&mut e.spot.meta.more, x)
    );
    println!("{:?}", other::flag(&mut e.spot.meta.flags, x));
}

macro_rules! at { ($($t:ty, $f:tt => $x:expr;)*) => { $(const _: [(); $x] = [(); std::mem::offset_of!($t, $f)];)* } }
type A = Exchange<[u64; 0]>;
at! {
    A, spot => 0x80;
    A, perps => 0x7c0;
    A, kind => 0xb9a;
    A, marks => 0x3ad8;
    l1::spot_meta::SpotMeta, scales => 0x288;
    l1::spot_meta::SpotMeta, flags => 0x2e8;
    l1::spot_meta::SpotMeta, more => 0x328;
    l1::exchange::PerpDex, scale => 0x4e0;
}
const _: [(); 0x510] = [(); size_of::<l1::exchange::PerpDex>()];
const _: [(); 0x158] = [(); size_of::<l1::spot_meta::TokenInfo>()];

fn main() {
    if std::env::args().count() == 1 {
        run::<[u64; 0]>(1)
    } else {
        run::<[u64; 0x16e]>(1)
    }
}
