use chrono::NaiveDateTime as Time;
use order::{Tx, fee};
use std::cmp::Reverse;
#[repr(C)]
pub struct Row(Tx, u64, Time, [u8; 20]);
pub fn tip(tx: &Tx, base: u64) -> Option<u128> {
    let diff = fee(tx).checked_sub(base as u128)?;
    Some(match tx {
        Tx::Legacy(_) | Tx::Eip2930(_) => diff,
        Tx::Eip1559(v) => diff.min(v.tx.max_priority_fee_per_gas),
        Tx::Eip4844(v) => diff.min(v.tx.max_priority_fee_per_gas),
        Tx::Eip7702(v) => diff.min(v.tx.max_priority_fee_per_gas),
    })
}
pub fn trim(rows: &mut [Row], base: u64) {
    rows.sort_by_key(|r| (Reverse(r.1), tip(&r.0, base)));
}
const _: () = {
    assert!(size_of::<Row>() == 384);
    assert!(std::mem::offset_of!(Row, 1) == 336);
    assert!(std::mem::offset_of!(Row, 2) == 344);
    assert!(std::mem::offset_of!(Row, 3) == 356);
};
