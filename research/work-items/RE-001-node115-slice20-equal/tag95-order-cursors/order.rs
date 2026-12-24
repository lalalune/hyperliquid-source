#[inline(never)]
fn order(a: Entries<'_>, b: Entries<'_>) -> core::cmp::Ordering {
    a.cmp(b)
}
pub fn compare(a: &Items, b: &Items) -> core::cmp::Ordering {
    order(a.entries(), b.entries())
}
