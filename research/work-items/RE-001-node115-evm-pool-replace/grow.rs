use chrono::NaiveDateTime as Time;
use order::Tx;
#[repr(C)]
pub struct Row(Tx, u64, Time, [u8; 20]);
const _: () = {
    assert!(size_of::<Row>() == 384);
};
#[unsafe(no_mangle)]
pub fn append(rows: &mut Vec<Row>, row: Row) {
    rows.push(row);
}
#[unsafe(no_mangle)]
pub fn push_item(rows: &mut Vec<order::Item>, item: order::Item) {
    rows.push(item);
}
#[unsafe(no_mangle)]
pub fn push_tx(rows: &mut Vec<Tx>, item: Tx) {
    rows.push(item);
}
#[unsafe(no_mangle)]
pub fn push_tip(rows: &mut Vec<(Option<u128>, [u8; 20])>, item: (Option<u128>, [u8; 20])) {
    rows.push(item);
}
#[unsafe(no_mangle)]
pub fn push_byte(v: &mut Vec<u8>, x: u8) {
    v.push(x);
}
#[unsafe(no_mangle)]
pub fn push_id(v: &mut Vec<[u8; 20]>, x: [u8; 20]) {
    v.push(x);
}
#[unsafe(no_mangle)]
pub fn reserve_rows(v: &mut Vec<Row>, n: usize) {
    v.reserve(n);
}
const _: () = {
    assert!(align_of::<Row>() == 16);
    assert!(std::mem::offset_of!(Row, 1) == 0x150);
    assert!(std::mem::offset_of!(Row, 2) == 0x158);
    assert!(std::mem::offset_of!(Row, 3) == 0x164);
};
