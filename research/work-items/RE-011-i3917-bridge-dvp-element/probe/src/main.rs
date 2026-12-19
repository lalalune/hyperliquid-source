use serde::Serialize;
use l1::Bridge;
use l1::Fill;
#[inline(never)]
pub fn encf(b: &Fill) -> Vec<u8> { rmp_serde::to_vec_named(b).unwrap() }

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn enc(b: &Bridge) -> Vec<u8> {
    rmp_serde::to_vec_named(b).unwrap()
}

#[inline(never)]
pub fn strs(v: &mut Vec<u8>, a: &[String]) {
    for x in a { rmp::encode::write_str(v, x).unwrap(); }
}

fn main() {
    // LAYOUT
    let r: Result<(), rmp_serde::encode::Error> = Ok(()); let w: [u64;3] = unsafe { std::mem::transmute(r) }; println!("{:x?}", w);
    let e: Result<(), rmp_serde::encode::Error> = Err(rmp_serde::encode::Error::DepthLimitExceeded); let w: [u64;3] = unsafe { std::mem::transmute(e) }; println!("{:x?}", w);

    let mut b = Bridge::default(); b.bal = std::env::args().count() as u64;
    let mut v = enc(std::hint::black_box(&b));
    let names: Vec<String> = std::env::args().collect();
    strs(&mut v, &names);
    let f = Fill::default(); v.extend(encf(std::hint::black_box(&f)));
    println!("{}", v.len());
}
