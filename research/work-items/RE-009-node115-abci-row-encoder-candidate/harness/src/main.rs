//! ABCI order row encoder (node #115 0x3be5030).
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use wire::*;
#[inline(never)]
#[unsafe(no_mangle)]
pub fn encode(row: &Row) -> Vec<u8> {
    let ot = row.order_type;
    let (code, trigger_px) = ot.wire();
    let is_buy = row.is_buy;
    let reduce_only = row.reduce_only;
    let has_cloid = row.cloid.is_some() as u8;
    let asset = row.asset;
    let px = row.px;
    let sz = row.sz;
    let mut v = [
        asset.to_be_bytes().to_vec(),
        px.to_be_bytes().to_vec(),
        sz.to_be_bytes().to_vec(),
    ]
    .concat();
    v.push(is_buy as u8 | (reduce_only as u8) << 1 | code << 2 | has_cloid << 6);
    if let OrderType::Trigger(_) = ot {
        v.extend(trigger_px.to_be_bytes());
    }
    if has_cloid & 1 != 0 {
        v.extend(row.cloid.unwrap());
    }
    v
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Row>() == 56);
    assert!(offset_of!(Row, px) == 0x10);
    assert!(offset_of!(Row, asset) == 0x20);
    assert!(offset_of!(Row, cloid) == 0x24);
    assert!(offset_of!(Row, is_buy) == 0x35);
};
fn main() {
    std::hint::black_box(encode as *const ());
}
