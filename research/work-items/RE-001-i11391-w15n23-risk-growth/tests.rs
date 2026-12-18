// SPDX-License-Identifier: MIT
#[path="probe.rs"] mod probe;
#[test]
fn growth_and_contents() {
    for initial in [0,1,2,3,4,5,7,8,15,16,31,64] {
        let mut rows = Vec::with_capacity(initial);
        for n in 0..129usize {
            let before_cap = rows.capacity();
            let before_len = rows.len();
            let row = std::array::from_fn(|i| (n as u64).wrapping_mul(0xdeadbeef).wrapping_add(i as u64));
            probe::append_row(&mut rows, row);
            assert_eq!(rows.len(), before_len+1);
            assert_eq!(rows.capacity(), if before_len==before_cap {4.max(before_cap*2)} else {before_cap});
            for (j, r) in rows.iter().enumerate() {
                for (i, word) in r.iter().enumerate() {assert_eq!(*word,(j as u64).wrapping_mul(0xdeadbeef).wrapping_add(i as u64));}
            }
        }
        let cap=rows.capacity();let ptr=rows.as_ptr();let old=rows.clone();
        assert!(rows.try_reserve(usize::MAX).is_err());
        assert_eq!(rows,old);assert_eq!(rows.capacity(),cap);assert_eq!(rows.as_ptr(),ptr);
        let mut held = Vec::with_capacity(initial);
        for n in 0..129 {
            let cap=held.capacity(); let len=held.len();
            probe::holdout(&mut held, [n;81]);
            assert_eq!(held.capacity(), if len==cap {4.max(2*cap)} else {cap});
            for (i,row) in held.iter().enumerate(){assert_eq!(*row,[i as u64;81]);}
        }
        let mut ballast=Vec::with_capacity(initial);
        for n in 0..129 {probe::calibration(&mut ballast,[n;17]);}
        for (i,row) in ballast.iter().enumerate(){assert_eq!(*row,[i as u8;17]);}
    }
}
#[test]
fn layout_overflow_boundaries() {
    for stride in [648usize,696] {
        let last=(isize::MAX as usize)/stride;
        assert!(std::alloc::Layout::from_size_align(last*stride,8).is_ok());
        assert!(std::alloc::Layout::from_size_align((last+1)*stride,8).is_err());
    }
}
