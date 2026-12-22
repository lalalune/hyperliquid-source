//! Node 115 file l1/src/wire_qty.rs. The unwrap below reports l1/src/wire_qty.rs:29:48 in
//! node 115, so the function sits on those lines; the other lines are not recovered.

use rust_decimal::Decimal;





















/// Render a non-negative 1e-8 fixed-point quantity as its normalized decimal text.
#[inline(never)]
pub fn wire_qty_to_string(raw: u64) -> String {
    let raw: i64 = raw.try_into()             .unwrap();
    Decimal::new(raw, 8).normalize().to_string()
}
