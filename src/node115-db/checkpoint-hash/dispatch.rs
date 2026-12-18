//! Storage root jobs at 0x54435b7 -> 0x57c3b30 -> 0x5b37320 on node #115.
//! The dispatcher only moves the slot. The visitor owns the boxed writer type.
use rayon::prelude::*;
pub enum Branch<T> {
    Children(Vec<Option<Branch<T>>>),
    Leaf(Box<T>),
}
#[repr(u8)]
// These are the four failure bytes. The success niche in Result is 4.
pub enum Failure {
    Reserved0,
    NotChildren,
    Reserved2,
    Count,
}
pub trait Visit<T>: Sync {
    fn visit(&self, out: &mut Branch<T>) -> Result<(), Failure>;
    fn create(&self) -> Branch<T>;
}

#[inline(never)]
pub fn fill<T: Send>(
    slots: &mut [Option<Branch<T>>; 59],
    entries: &[&dyn Visit<T>; 59],
) -> Result<(), Failure> {
    let groups = entries.each_ref().map(std::slice::from_ref);
    slots
        .par_iter_mut()
        .zip(groups)
        .try_for_each(|(slot, group)| {
            group
                .iter()
                .try_for_each(|item| item.visit(slot.get_or_insert_with(|| item.create())))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counter {
        creates: AtomicUsize,
        visits: AtomicUsize,
        fail: Option<u8>,
    }
    impl Visit<usize> for Counter {
        fn create(&self) -> Branch<usize> {
            self.creates.fetch_add(1, Ordering::Relaxed);
            Branch::Leaf(Box::new(0))
        }

        fn visit(&self, out: &mut Branch<usize>) -> Result<(), Failure> {
            self.visits.fetch_add(1, Ordering::Relaxed);
            let Branch::Leaf(n) = out else {
                return Err(Failure::NotChildren);
            };
            **n += 1;
            match self.fail {
                Some(0) => Err(Failure::Reserved0),
                Some(1) => Err(Failure::NotChildren),
                Some(2) => Err(Failure::Reserved2),
                Some(3) => Err(Failure::Count),
                _ => Ok(()),
            }
        }
    }

    fn counter(fail: Option<u8>) -> Counter {
        Counter {
            creates: AtomicUsize::new(0),
            visits: AtomicUsize::new(0),
            fail,
        }
    }

    #[test]
    fn initialized_slot_skips_constructor_and_keeps_ordinal() {
        let c = counter(None);
        let mut slots = std::array::from_fn(|_| None);
        slots[23] = Some(Branch::Leaf(Box::new(6)));
        assert!(fill(&mut slots, &[&c; 59]).is_ok());
        assert_eq!(c.creates.load(Ordering::Relaxed), 58);
        assert_eq!(c.visits.load(Ordering::Relaxed), 59);
        for (i, slot) in slots.iter().enumerate() {
            let Some(Branch::Leaf(n)) = slot else {
                panic!("missing leaf")
            };
            assert_eq!(**n, if i == 23 { 7 } else { 1 });
        }
    }

    #[test]
    fn first_failure_stops_a_serial_worker_after_construction() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        for status in 0..4 {
            let c = counter(Some(status));
            let mut slots = std::array::from_fn(|_| None);
            let actual = pool.install(|| fill(&mut slots, &[&c; 59]));
            assert_eq!(actual.unwrap_err() as u8, status);
            assert_eq!(c.creates.load(Ordering::Relaxed), 1);
            assert_eq!(c.visits.load(Ordering::Relaxed), 1);
            assert!(matches!(slots[0], Some(Branch::Leaf(_))));
            assert!(slots[1..].iter().all(Option::is_none));
        }
    }
}
