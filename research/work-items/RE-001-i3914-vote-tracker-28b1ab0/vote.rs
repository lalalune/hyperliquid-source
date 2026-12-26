#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
pub struct Item(pub Digest, pub u64, pub u64);
impl Quorum<Address, Share> for base::StakeMap {
    fn has(&self, s: Address) -> bool {
        self.contains(&s)
    }
    fn reached(&self, _: &Share, set: &BTreeSet<Address>) -> bool {
        self.enough(set)
    }
}
type Voter = Tracker<u64, Item, Address, Address, Signature, Share>;
#[no_mangle]
#[inline(never)]
fn a28b1ab0(
    t: &mut Voter,
    k: u64,
    d: Item,
    s: Signers<Address, Address>,
    v: &Signature,
    q: &base::StakeMap,
    m: &&BTreeSet<Address>,
) -> Option<Agreed<Address, Address, Signature, Item>> {
    t.add(k, d, s, v, q, m)
}
fn main() {
    black_box(Sets::has_quorum as fn(&Sets, u64, &BTreeSet<Digest>) -> bool);
    black_box((
        a368acd0 as *const (),
        a368d380 as *const (),
        a368e2e0 as *const (),
        a28b1ab0 as *const (),
    ));
}

impl PartialEq for Item {
    fn eq(&self, b: &Self) -> bool {
        self.0 == b.0 && self.1 == b.1 && self.2 == b.2
    }
}
