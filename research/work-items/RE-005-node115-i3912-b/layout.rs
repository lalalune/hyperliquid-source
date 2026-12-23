// MIT. Native layout witnesses. Opaque fields model only size and alignment.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};

struct Order(Vec<[u64; 7]>, [u64; 8]);
enum Proxy {
    Approval(bool),
    Liquidator(bool),
    Reduce(bool),
    Cancel(Vec<[u64; 2]>, bool),
    All(Option<Vec<u32>>),
    Place(Order),
    Send(String, [u8; 20]),
}
enum Prices {
    Tree(BTreeMap<String, String>),
    Queue(VecDeque<(String, String)>),
}
enum Operation {
    Proxy([u8; 20], Proxy),
    Oracle(Prices),
}
#[repr(C)]
struct Star(Operation, String);

#[no_mangle]
#[inline(never)]
fn route(op: &Operation) -> u64 {
    match op {
        Operation::Proxy(_, p) => match p {
            Proxy::Approval(_) | Proxy::Liquidator(_) | Proxy::Reduce(_) => 1,
            Proxy::Cancel(..) => 2,
            Proxy::All(None) => 3,
            Proxy::All(Some(_)) => 4,
            Proxy::Place(_) => 5,
            Proxy::Send(..) => 6,
        },
        Operation::Oracle(Prices::Tree(_)) => 7,
        Operation::Oracle(Prices::Queue(_)) => 8,
    }
}
fn main() {
    let star = Star(
        Operation::Proxy([0; 20], Proxy::Place(Order(vec![], [0; 8]))),
        String::new(),
    );
    let base = &star as *const Star as usize;
    if let Operation::Proxy(user, Proxy::Place(order)) = &star.0 {
        println!(
            "{} {} {} {} {} {} {}",
            size_of::<Star>(),
            offset_of!(Star, 1),
            offset_of!(Star, 0),
            user.as_ptr() as usize - base,
            order as *const Order as usize - base,
            size_of::<Order>(),
            size_of::<[u64; 7]>()
        );
    }
}
