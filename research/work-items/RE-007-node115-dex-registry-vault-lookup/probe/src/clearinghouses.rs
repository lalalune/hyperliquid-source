// The first house supplies the first of three context references.
// Keep the observed Location on the fallible access.
#[inline(always)]
fn first_house(houses: &[Ch]) -> &Ch {
    // The projected error has a nontrivial destructor, even on a hit.
    // Using ok_or preserves the eager construction and the drop.
    let first = houses.first();
    let clearinghouse = first.ok_or(L1Error::UnknownPdi);

    // Node #115 records line 11, column 29.
    let ch0 = clearinghouse.unwrap();
    ch0
}
