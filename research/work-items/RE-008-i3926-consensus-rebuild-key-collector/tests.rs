// SPDX-License-Identifier: MIT
#[path = "collector.rs"] mod collector;
use collector::{Cursor, Destination, collect_history_keys};
#[no_mangle]
unsafe extern "C-unwind" fn next_key(cursor: *mut Cursor) -> *const [u8;20] {
    let w = &mut (*cursor).words;
    assert_eq!(*(w[4] as *const usize), w[5], "length published prematurely");
    assert_eq!(w[7], 0x1234);
    assert_eq!(w[8], 0x5678);
    if w[2] == w[3] { panic!("fixture iterator unwind"); }
    if w[2] == w[1] { return core::ptr::null(); }
    let key = (w[0] as *const [u8;20]).add(w[2]);
    w[2] += 1;
    key
}
fn exercise(n: usize, initial: usize, fail: usize) {
    let keys: Vec<[u8;20]> = (0..n).map(|i| core::array::from_fn(|j| (i*23+j*13) as u8)).collect();
    let mut allocation = vec![[0xa5;20]; initial+n+2];
    let mut length = usize::MAX;
    let input = Cursor { words: [keys.as_ptr() as usize, n, 0, fail, &mut length as *mut usize as usize, usize::MAX, 0, 0x1234, 0x5678] };
    let original = input.words;
    let output = Destination { published_length: &mut length, initial_length: initial, allocation: allocation.as_mut_ptr() };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe { collect_history_keys(&input, &output) }));
    let copied = n.min(fail);
    assert_eq!(result.is_err(), fail <= n);
    assert_eq!(length, initial + copied);
    assert_eq!(input.words, original, "collector must advance only its local cursor");
    assert_eq!(&allocation[initial..initial+copied], &keys[..copied]);
    assert!(allocation[..initial].iter().all(|x| *x == [0xa5;20]));
    assert!(allocation[initial+copied..].iter().all(|x| *x == [0xa5;20]));
}
#[test] fn normal_boundaries_and_full_key_width() {
    for n in 0..=32 { for initial in [0,1,7] { exercise(n, initial, usize::MAX); } }
}
#[test] fn unwind_publishes_only_completed_copies() {
    for n in 0..=24 { for initial in [0,1,7] { for fail in 0..=n { exercise(n, initial, fail); } } }
}
#[test] fn physical_layout() {
    assert_eq!(size_of::<Cursor>(),72);
    assert_eq!(size_of::<Destination>(),24);
    assert_eq!(core::mem::offset_of!(Destination, allocation),16);
    assert_eq!(core::mem::offset_of!(Destination, initial_length),8);
}
