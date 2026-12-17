//! Logical projection of #115 spot TWAP result consumer 0x5a124d0.
//! Rows project native +0x258/+0x260/+0x268, stride 0x288.
//! Lookup, formatting, event construction and removal stay external.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: u64,
    pub first: u64,
    pub second: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow {
    FoldFirst,
    FoldSecond,
    TotalFirst,
    TotalSecond,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Continuation {
    Advance,
    /// Native code formats the failure, appends tag 4, then removes the order.
    EmitFailureThenRemove,
}
fn add(a: u64, b: u64, site: Overflow, report: &mut impl FnMut(Overflow)) -> u64 {
    a.checked_add(b).unwrap_or_else(|| {
        report(site);
        u64::MAX
    })
}
/// Diagnostics precede the key check; validation applies to the complete fold.
/// Diagnostic callbacks must return normally for these continuation semantics.
pub fn fold(rows: &[Row], mut report: impl FnMut(Overflow)) -> (u64, u64) {
    let Some(head) = rows.first() else {
        return (0, 0);
    };
    let (mut first, mut second) = (head.first, head.second);
    for row in &rows[1..] {
        first = add(first, row.first, Overflow::FoldFirst, &mut report);
        second = add(second, row.second, Overflow::FoldSecond, &mut report);
        if row.key != head.key {
            return (0, 0);
        }
    }
    if first == 0 || first > second {
        (0, 0)
    } else {
        (first, second)
    }
}
/// Branch after successful user/order lookup. For tag 0xc8, encoded_error is
/// result +8. Native BT uses the low six bits of its index. Units are unresolved.
pub fn apply(
    totals: &mut (u64, u64),
    tag: u16,
    encoded_error: u64,
    rows: &[Row],
    mut report: impl FnMut(Overflow),
) -> Continuation {
    if tag == 0x1a2 {
        let (first, second) = fold(rows, &mut report);
        totals.0 = add(totals.0, first, Overflow::TotalFirst, &mut report);
        totals.1 = add(totals.1, second, Overflow::TotalSecond, &mut report);
        Continuation::Advance
    } else if tag == 0xc8 {
        let index = if encoded_error & (1 << 63) != 0 {
            encoded_error ^ (1 << 63)
        } else {
            2
        };
        if (0x07fc02f9_u64 >> (index & 63)) & 1 == 0 {
            Continuation::Advance
        } else {
            Continuation::EmitFailureThenRemove
        }
    } else {
        Continuation::EmitFailureThenRemove
    }
}
