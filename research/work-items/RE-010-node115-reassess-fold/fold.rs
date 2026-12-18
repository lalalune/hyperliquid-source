#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
type Key = [u8; 20];
type Values = Vec<[u64; 19]>;
#[repr(C)]
pub struct Input {
    tag: u64,
    data: [u64; 8],
    key: Key,
    tail: u32,
}
pub struct Context<'a>(&'a u64, &'a u32, &'a u64, &'a [u64; 2]);
#[cfg(not(test))]
extern "Rust" {
    fn query(s: &u64, r: &(Key, &[u64; 8]), i: u32, t: u64, u: u64, v: u64) -> Values;
}

mod selector {
    use super::*;
    #[inline(never)]
    pub unsafe fn select(s: &u64, r: &(Key, &[u64; 8]), i: u32, t: u64, u: u64, v: u64) -> Values {
        query(s, r, i, t, u, v)
    }
}
use selector::select;
impl Context<'_> {
    #[inline(always)]
    fn choose(&self, item: (&Key, &[u64; 8])) -> Option<(Key, Values)> {
        let pair = (*item.0, item.1);
        let v = unsafe { select(self.0, &pair, *self.1, *self.2, self.3[0], self.3[1]) };
        (!v.is_empty()).then(|| (*item.0, v))
    }
}
use rayon::iter::plumbing::Folder;
type Row = (Key, Values);
pub struct Acc<'a>(Vec<Row>, &'a &'a Context<'a>);
impl<'a> Folder<(&Key, &[u64; 8])> for Acc<'a> {
    type Result = Vec<Row>;
    #[inline(always)]
    fn consume(self, item: (&Key, &[u64; 8])) -> Self {
        let filter = self.1;
        if let Some(mapped) = filter.choose(item) {
            let mut rows = Owned(ManuallyDrop::new(self.0));
            rows.0.push(mapped);
            Self(rows.take(), filter)
        } else {
            self
        }
    }
    fn full(&self) -> bool {
        false
    }
    fn complete(self) -> Vec<Row> {
        self.0
    }
}
#[no_mangle]
pub fn fold<'a>(acc: Acc<'a>, iter: (std::slice::Iter<'_, Input>, &())) -> Acc<'a> {
    acc.consume_iter(iter.0.map(|item| (&item.key, &item.data)))
}
use std::mem::ManuallyDrop;
struct Owned(ManuallyDrop<Vec<Row>>);
impl Owned {
    fn take(self) -> Vec<Row> {
        // Suppress the guard before moving its sole initialized vector out.
        let mut this = ManuallyDrop::new(self);
        unsafe { ManuallyDrop::take(&mut this.0) }
    }
}
mod cleanup {
    use super::*;
    #[inline(never)]
    pub unsafe extern "C" fn release(rows: &mut Vec<Row>) {
        // The guard owns the vector during push. Its field has no automatic drop.
        std::ptr::drop_in_place(rows);
    }
}
impl Drop for Owned {
    #[inline(always)]
    fn drop(&mut self) {
        // Only a guard that still owns an initialized vector can reach Drop.
        unsafe { cleanup::release(&mut *self.0) }
    }
}

// Synthetic selector. Exercise empty buffers with and without an allocation.
#[cfg(test)]
unsafe fn query(s: &u64, r: &(Key, &[u64; 8]), i: u32, t: u64, u: u64, v: u64) -> Values {
    assert_eq!((*s, i, t, u, v), (11, 12, 13, 14, 15));
    assert_eq!(r.0[19] as u64, r.1[1]);
    match r.1[0] {
        0 => Vec::new(),
        1 => Vec::with_capacity(3),
        99 => panic!("selector"),
        n => vec![[r.1[1]; 19]; n as usize - 1],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn input(n: u8) -> Input {
        let mut data = [0; 8];
        data[0] = (n % 4) as u64;
        data[1] = n as u64;
        Input {
            tag: 0,
            data,
            key: [n; 20],
            tail: 0,
        }
    }

    #[test]
    fn offsets() {
        assert_eq!(
            (
                size_of::<Input>(),
                offset_of!(Input, data),
                offset_of!(Input, key)
            ),
            (96, 8, 72)
        );
        assert_eq!(
            (size_of::<Row>(), offset_of!(Row, 1), size_of::<[u64; 19]>()),
            (48, 24, 152)
        );
        assert_eq!((size_of::<Acc>(), offset_of!(Acc, 1)), (32, 24));
    }

    #[test]
    fn filter_append_and_grow() {
        let ctx = &Context(&11, &12, &13, &[14, 15]);
        for n in [0, 1, 2, 3, 4, 7, 8, 9, 64, 65, 255] {
            let inputs: Vec<_> = (0..n).map(input).collect();
            for seed in [vec![], vec![([3; 20], vec![[7; 19]])]] {
                let mut expected = seed.clone();
                for k in 0..n {
                    if k % 4 >= 2 {
                        expected.push(([k; 20], vec![[k as u64; 19]; (k % 4 - 1) as usize]));
                    }
                }
                let result = fold(Acc(seed, &ctx), (inputs.iter(), &()));
                assert!(std::ptr::eq(result.1, &ctx));
                assert_eq!(result.complete(), expected);
            }
        }
    }

    #[test]
    fn cleanup_paths() {
        let ctx = &Context(&11, &12, &13, &[14, 15]);
        let mut inputs = [input(3), input(4)];
        inputs[1].data[0] = 99;
        let err = std::panic::catch_unwind(|| fold(Acc(vec![], &ctx), (inputs.iter(), &())));
        assert!(err.is_err());
        let err = std::panic::catch_unwind(|| {
            let _guard = Owned(ManuallyDrop::new(vec![([4; 20], vec![[1; 19]])]));
            panic!("guard in scope");
        });
        assert!(err.is_err());
    }
}
