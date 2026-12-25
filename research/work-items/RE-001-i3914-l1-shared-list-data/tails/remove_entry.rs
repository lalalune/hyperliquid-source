
/// Other instances of remove_entry for the same object file. They share no type with the matched one except the key. Instances of one function
/// are ordered by the hash of their types, so there are several and at least one of them stands behind the matched one.
pub struct ZzGuard<const N: usize>(fn());
impl<const N: usize> Drop for ZzGuard<N> {
    fn drop(&mut self) {
        (self.0)()
    }
}
impl<const N: usize> Ballots<u8> for ZzGuard<N> {
    type HardVoter = u8;
    fn hard_voters(&self, value: &u8) -> Option<BTreeSet<u8>> {
        (self.0)();
        (usize::from(*value) == N).then(BTreeSet::new)
    }
}
pub struct ZzEntries<const N: usize>(fn() -> Option<VoteEntry<u8, ZzGuard<N>>>);
impl<const N: usize> VoteEntries<Address> for ZzEntries<N> {
    type Value = u8;
    type Ballots = ZzGuard<N>;
    fn take(&mut self, _: &Address) -> Option<VoteEntry<u8, ZzGuard<N>>> {
        (self.0)()
    }
}
type ZzRemove<const N: usize> = fn(&mut ZzEntries<N>, &Address) -> Option<BTreeSet<u8>>;
#[used]
static ZZ_TAIL_USED: (ZzRemove<1>, ZzRemove<2>, ZzRemove<3>, ZzRemove<4>, ZzRemove<5>, ZzRemove<6>) =
    (remove_entry, remove_entry, remove_entry, remove_entry, remove_entry, remove_entry);
