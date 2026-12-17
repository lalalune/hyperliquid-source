// Fixed 128-bucket fixture. Keep the allocation alive until both calls return.
pub fn with_table(
    seeds: [u64; 2],
    rows: Vec<[u64; 3]>,
    buckets: &[usize],
    controls: &[u8],
    size: u8,
    wei: u8,
    run: &dyn Fn(&Meta),
) {
    std::hint::black_box(FIND);
    assert_eq!(buckets.len(), 128);
    assert_eq!(controls.len(), 144);
    assert_eq!(&controls[..16], &controls[128..]);
    assert!(controls[..128].contains(&255));
    let mut storage = [0usize; 146];
    for (dst, src) in storage[..128].iter_mut().zip(buckets.iter().rev()) {
        *dst = *src;
    }
    // The pointer and all reverse buckets are inside one aligned allocation.
    // 18 words remain for the complete controls and their repeated prefix.
    let ctrl = unsafe {
        let p = storage.as_mut_ptr().add(128).cast::<u8>();
        p.copy_from_nonoverlapping(controls.as_ptr(), 144);
        p
    };
    let mut tokens = vec![[0; 344]; 2];
    tokens[0][72] = size;
    tokens[1][73] = wei;
    let m = Meta {
        pairs: vec![[0, 1, 0, 0]],
        tokens,
        reserved: [0; 3],
        table: Table {
            rows,
            ctrl,
            mask: 127,
            other: [0; 2],
        },
        // Pinned rustc only. Two unrestricted u64 hash keys.
        seeds: unsafe { std::mem::transmute::<[u64; 2], RandomState>(seeds) },
    };
    run(&m);
}
