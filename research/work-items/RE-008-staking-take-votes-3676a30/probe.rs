//! Node #115, RE-008. Probe only. The two payload types stand in for their observed layouts.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
mod base;
use base::L1Map;

type Address = [u8; 20];
type Time = (i32, u32, u32);
type Votes = L1Map<Address, Time>;

pub enum Set {
    Ring(std::collections::VecDeque<Time>),
    Tree(std::collections::BTreeSet<Time>),
}

type Info = (Votes, Set);
type Bucket = (L1Map<(), Info>, u64);

#[repr(C)]
pub struct Tracker {
    header: [u64; 3],
    targets: L1Map<Address, Bucket>,
}

#[unsafe(no_mangle)]
pub fn take_votes(t: &mut Tracker, k: &Address) -> Option<Votes> {
    let row = t.targets.remove(k)?;
    let mut bucket = row.0;
    let (votes, _) = bucket.remove(&())?;
    Some(votes)
}

// Expose independent consumers so rustc can share the two owning iterator steps.
#[unsafe(no_mangle)]
pub fn time_next(it: &mut std::collections::btree_set::IntoIter<Time>) -> Option<Time> {
    it.next()
}

#[unsafe(no_mangle)]
pub fn vote_next(it: &mut std::collections::btree_map::IntoIter<Address, Time>) -> Option<(Address, Time)> {
    it.next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drained_once() {
        assert_eq!(size_of::<Bucket>(), 40);
        assert_eq!(size_of::<Info>(), 64);
        assert_eq!(size_of::<Votes>(), 32);
        assert_eq!(std::mem::offset_of!(Tracker, targets), 24);
        let mut t = Tracker { header: [9; 3], targets: L1Map::new() };
        assert!(take_votes(&mut t, &[0; 20]).is_none());
        t.targets.insert([0; 20], (L1Map::new(), 5));
        assert!(take_votes(&mut t, &[0; 20]).is_none());
        assert!(t.targets.is_empty());
        for n in [1, 80] {
            for i in 0..n {
                let mut rows = L1Map::new();
                let mut votes = L1Map::new();
                for j in 0..n {
                    votes.insert([j; 20], (i.into(), j.into(), 0));
                }
                let set = if n == 1 { Set::Ring([(1, 2, 3)].into()) }
                    else { Set::Tree((0..80).map(|d| (d, 0, 0)).collect()) };
                rows.insert((), (votes, set));
                t.targets.insert([i; 20], (rows, 7));
            }
            for i in 0..n {
                let votes = take_votes(&mut t, &[i; 20]).unwrap();
                assert_eq!(votes.len(), usize::from(n));
                assert_eq!(votes.get(&[i; 20]), Some(&(i.into(), i.into(), 0)));
                assert!(take_votes(&mut t, &[i; 20]).is_none());
            }
            assert!(t.targets.is_empty());
        }
        assert_eq!(t.header, [9; 3]);
    }
}
