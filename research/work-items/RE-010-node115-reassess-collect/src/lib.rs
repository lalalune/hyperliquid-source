use rayon::prelude::*;
#[cfg(not(test))]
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
    fn fee_probe_select(s: &u64, r: (Key, &[u64; 8]), i: u32, t: u64, u: u64, v: u64) -> Values;
}

impl Context<'_> {
    #[inline(always)]
    fn choose(&self, item: (Key, &[u64; 8])) -> Option<(Key, Values)> {
        let v = unsafe { fee_probe_select(self.0, item, *self.1, *self.2, self.3[0], self.3[1]) };
        if v.is_empty() {
            None
        } else {
            Some((item.0, v))
        }
    }
}
#[no_mangle]
pub fn collect_rows(source: &[Input], ctx: &Context) -> Vec<(Key, Values)> {
    source
        .par_iter()
        .map(|item| (item.key, &item.data))
        .filter_map(move |r| ctx.choose(r))
        .collect()
}

// Stand-in to test the adapter with empty and nonempty selector results.
#[cfg(test)]
unsafe fn fee_probe_select(s: &u64, r: (Key, &[u64; 8]), i: u32, t: u64, u: u64, v: u64) -> Values {
    vec![[s + i as u64 + t + u + v; 19]; r.1[0] as usize]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn strides() {
        assert_eq!(size_of::<Input>(), 96);
        assert_eq!(offset_of!(Input, data), 8);
        assert_eq!(offset_of!(Input, key), 72);
        assert_eq!(size_of::<(Key, Values)>(), 48);
        assert_eq!(offset_of!((Key, Values), 1), 24);
        assert_eq!(size_of::<[u64; 19]>(), 152);
    }

    #[test]
    fn empty_and_mixed_chunks() {
        let ctx = Context(&1, &2, &3, &[4, 5]);
        for n in [0, 1, 2, 3, 64, 65, 255] {
            let mut input: Vec<_> = (0..n)
                .map(|k| Input {
                    tag: 0,
                    data: [0; 8],
                    key: [k; 20],
                    tail: 0,
                })
                .collect();
            assert!(collect_rows(&input, &ctx).is_empty());
            for (k, row) in input.iter_mut().enumerate() {
                row.data[0] = (k % 3) as u64;
            }
            let expected: Vec<_> = (0..n)
                .filter(|k| k % 3 != 0)
                .map(|k| ([k; 20], vec![[15; 19]; (k % 3) as usize]))
                .collect();
            assert_eq!(collect_rows(&input, &ctx), expected);
        }
    }
}
