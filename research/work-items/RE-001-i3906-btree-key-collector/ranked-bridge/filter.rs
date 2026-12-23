// SPDX-License-Identifier: MIT
use rayon::prelude::*;
type Key = [u8; 20];
#[repr(C)]
pub struct Task<'a>(
    Vec<&'a Key>,
    &'a usize,
    &'a u64,
    &'a u8,
    &'a usize,
    &'a usize,
);

#[cfg(not(test))]
extern "Rust" {
    fn lookup_impl(context: &usize, key: Key) -> Option<&usize>;
    fn rank_impl(
        asset: u64,
        flag: u8,
        a: &usize,
        b: &usize,
        key: &Key,
        hit: &usize,
    ) -> Option<Ranked>;
}
#[inline(never)]
fn lookup(context: &usize, key: Key) -> Option<&usize> {
    unsafe { lookup_impl(context, key) }
}
#[inline(never)]
fn rank(asset: u64, flag: u8, a: &usize, b: &usize, key: &Key, hit: &usize) -> Option<Ranked> {
    unsafe { rank_impl(asset, flag, a, b, key, hit) }
}
#[no_mangle]
pub fn project(task: Task) -> Selection {
    let Task(keys, context, asset, flag, a, b) = task;
    keys.into_par_iter()
        .filter_map(move |key| {
            let hit = lookup(context, *key)?;
            rank(*asset, *flag, a, b, key, hit)
        })
        .collect()
}

#[cfg(test)]
unsafe fn lookup_impl(context: &usize, key: Key) -> Option<&usize> {
    (key[0] % 2 == 0).then_some(context)
}
#[cfg(test)]
unsafe fn rank_impl(
    asset: u64,
    flag: u8,
    a: &usize,
    b: &usize,
    key: &Key,
    hit: &usize,
) -> Option<Ranked> {
    assert_eq!((asset, flag, *a, *b, *hit), (15, 1, 2, 3, 4));
    assert_eq!(key[0] % 2, 0);
    (key[0] % 3 == 0).then_some(Ranked(Score(0), *key))
}
#[test]
fn split_collect() {
    assert_eq!(std::mem::size_of::<Task>(), 64);
    for threads in [1, 3] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        for count in [0, 1, 2, 7, 257, 4096] {
            let keys: Vec<_> = (0..count).rev().map(|i| [(i % 251) as u8; 20]).collect();
            let got = pool.install(|| project(Task(keys.iter().collect(), &4, &15, &1, &2, &3)));
            let expected: Vec<_> = (0..count.min(251))
                .step_by(6)
                .map(|i| [i as u8; 20])
                .collect();
            assert_eq!(
                got.into_iter().map(|row| row.1).collect::<Vec<_>>(),
                expected
            );
        }
    }
}
