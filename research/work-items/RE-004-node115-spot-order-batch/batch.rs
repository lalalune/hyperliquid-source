//! Collect the spot iterator before processing any of the selected orders.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("source.rs");

#[inline(never)]
fn gather<I: Iterator<Item = Item>>(mut it: I) -> Vec<Item> {
    let Some(first) = rollover(&mut it) else {
        return Vec::new();
    };
    let mut initial = Vec::with_capacity(4);
    initial.push(first);
    let mut items = initial;
    append(&mut items, it);
    items
}

#[inline(always)]
fn append<I: Iterator<Item = Item>>(items: &mut Vec<Item>, mut rest: I) {
    while let Some(item) = rollover(&mut rest) {
        let n = items.len();
        if n == items.capacity() {
            items.reserve(1);
        }
        // SAFETY: after a successful reserve there is space for at least one
        // more Item. The write initializes exactly the next slot. A panic
        // during polling or reserve leaves the initialized length unchanged.
        unsafe {
            items.as_mut_ptr().add(n).write(item);
            items.set_len(n + 1);
        }
    }
}

fn take<I: Iterator<Item = Item>>(it: I) -> Vec<Item> {
    black_box(gather::<I> as fn(I) -> Vec<Item>)(it)
}

pub fn batch<'a>(
    rows: Vec<Descriptor<'a>>,
    meta: &'a Vec<[u64; 4]>,
    owner: &'a Address,
    context: &'a u64,
) -> Vec<Item> {
    take(stream(rows, meta, owner, context))
}

fn main() {
    black_box(root as *const ());
    black_box(batch as *const ());
    black_box(Vec::<[usize; 4]>::reserve as fn(&mut Vec<[usize; 4]>, usize));
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    #[test]
    fn full_then_grow() {
        for n in [0, 1, 3, 4, 5, 8, 17] {
            let rows = (0..n).map(|i| (i % 2, i as u64));
            let result = gather(rows.clone());
            assert!(result.iter().copied().eq(rows));
            if n <= 4 {
                assert_eq!(result.capacity(), if n == 0 { 0 } else { 4 });
            }
        }
    }

    #[test]
    fn release_before_and_after_allocation() {
        struct Failing<'a>(&'a std::cell::Cell<usize>, usize);
        impl Iterator for Failing<'_> {
            type Item = Item;
            fn next(&mut self) -> Option<Item> {
                if self.1 == 0 {
                    panic!("poll failure");
                }
                self.1 -= 1;
                Some((self.1, 0))
            }
        }
        impl Drop for Failing<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        for n in [0, 1, 4, 5] {
            let drops = std::cell::Cell::new(0);
            let it = Failing(&drops, n);
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || gather(it))).is_err()
            );
            assert_eq!(drops.get(), 1);
        }
    }
}
