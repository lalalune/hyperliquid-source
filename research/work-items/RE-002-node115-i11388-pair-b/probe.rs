// MIT. Layout witnesses for the fee-history reward input. Static probe only.
extern crate heap;

#[derive(Clone)]
pub struct Log {
    pub address: [u8; 20],
    pub fields: LogData,
}
#[derive(Clone)]
pub struct LogData {
    pub topics: Vec<[u8; 32]>,
    pub data: bytes::Bytes,
}
#[derive(Clone)]
pub struct Receipt {
    pub kind: u8,
    pub success: bool,
    pub cumulative: u64,
    pub logs: Vec<Log>,
}

#[derive(Clone)]
#[repr(C)]
pub struct Out {
    logs: Vec<Log>,
    cumulative: u64,
    success: bool,
    kind: u8,
}
#[inline(never)]
#[no_mangle]
pub fn receipt_clone(rows: std::slice::Iter<'_, Receipt>) -> Vec<Out> {
    let n = rows.len();
    let (p, _, cap) = Vec::<Out>::with_capacity(n).into_raw_parts();
    // The pinned non-ZST Vec requests precisely n elements. Preserve the
    // explicit count on the empty path too. Check before taking ownership.
    debug_assert_eq!(cap, n);
    let mut out = unsafe { Vec::from_raw_parts(p, 0, n) };
    out.extend(rows.cloned().map(|r| Out {
        logs: r.logs,
        cumulative: r.cumulative,
        success: r.success,
        kind: r.kind,
    }));
    out
}
fn main() {
    std::hint::black_box(receipt_clone as fn(_) -> _);
    std::hint::black_box(Vec::<Log>::clone as fn(_) -> _);
    std::hint::black_box(std::ptr::drop_in_place::<Vec<Out>> as unsafe fn(_));
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Receipt>() == 40 && size_of::<Out>() == 40);
    assert!(offset_of!(Receipt, logs) == 0 && offset_of!(Receipt, cumulative) == 24);
    assert!(offset_of!(Receipt, success) == 32 && offset_of!(Receipt, kind) == 33);
    assert!(size_of::<Log>() == 80 && offset_of!(Log, address) == 56);
    assert!(offset_of!(LogData, topics) == 0 && offset_of!(LogData, data) == 24);
};
