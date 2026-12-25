//! Keeps the per-user selection alive for two exchange layouts. The binary is compiled, never run.
mod other;
use l1::exchange::Exchange;
use l1::qtys::{Wei, impl_ntl::Ntl};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn run<P>(x: usize) {
    let e = unsafe { &*(std::hint::black_box(x) as *const Exchange<P>) };
    let got = e.fee_updates(
        &base::User([1; 20]),
        e.today,
        Ntl(x as u64),
        (x > 1).then_some(Wei(x as u64)),
    );
    println!("{}", got.len());
}

#[inline(never)]
fn change(x: usize) {
    let e = unsafe { &mut *(std::hint::black_box(x) as *mut Exchange<()>) };
    let user = base::User([x as u8; 20]);
    println!("{}", l1::other::spot(&mut e.spot.users, user));
    println!("{}", l1::other::perp(&mut e.perps[0].users, user));
    println!("{}", other::subs(&mut e.sub_accounts.map, user));
    println!("{}", l1::other::users(&mut e.excluded.set, user));
    println!("{}", other::links(&mut e.links.map, user));
}

fn main() {
    let x = std::env::args().count();
    if x == 3 {
        change(x);
    }
    if x == 1 {
        run::<[u64; 0]>(x)
    } else {
        run::<[u64; 0x16e]>(x)
    }
}
