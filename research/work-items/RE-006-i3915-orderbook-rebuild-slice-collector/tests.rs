use std::{
    alloc::{alloc, dealloc, Layout},
    cell::RefCell,
    panic::{catch_unwind, AssertUnwindSafe},
};
#[derive(Default)]
struct State {
    seen: Vec<u64>,
    events: Vec<String>,
    fail_at: Option<usize>,
    null_alloc: bool,
    fail_grow: bool,
}
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
unsafe fn slice(out: *mut Row, context: *mut *mut [usize; 6], key: *const Key) {
    let k = (*key).0;
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let index = s.seen.len();
        s.seen.push(k[1]);
        s.events.push(format!("slice:{}", k[1]));
        if s.fail_at == Some(index) {
            drop(s);
            panic!("callback");
        }
    });
    // Visible context mutation follows the supplied iterator, then the local copy.
    (**context)[0] += 1;
    let mut words = [0; 14];
    words[0] = k[0];
    for i in 1..14 {
        words[i] = k[1].wrapping_mul(37).wrapping_add(i as u64);
    }
    out.write(Row(words));
}
unsafe fn allocate(bytes: usize) -> *mut Row {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.events.push(format!("alloc:{bytes}"));
        if s.null_alloc {
            core::ptr::null_mut()
        } else {
            alloc(Layout::from_size_align(bytes, 8).unwrap()).cast()
        }
    })
}
unsafe fn release(pointer: *mut u8, bytes: usize, flags: usize) {
    assert_eq!(flags, 0);
    STATE.with(|s| s.borrow_mut().events.push(format!("free:{bytes}")));
    dealloc(pointer, Layout::from_size_align(bytes, 8).unwrap());
}
unsafe fn allocation_error(align: usize, bytes: usize) -> ! {
    assert_eq!((align, bytes), (8, 448));
    panic!("allocation");
}
unsafe fn grow(out: *mut Output, len: usize, additional: usize, align: usize, size: usize) {
    assert_eq!((len, additional, align, size), ((*out).capacity, 1, 8, 112));
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.events.push("grow".into());
        if s.fail_grow {
            drop(s);
            panic!("grow");
        }
    });
    let new_capacity = (*out).capacity * 2;
    let pointer = alloc(Layout::from_size_align(new_capacity * 112, 8).unwrap()).cast::<Row>();
    core::ptr::copy_nonoverlapping((*out).pointer, pointer, len);
    release((*out).pointer.cast(), (*out).capacity * 112, 0);
    (*out).pointer = pointer;
    (*out).capacity = new_capacity;
}
fn run(
    tags: &[u64],
    fail: Option<usize>,
    null_alloc: bool,
    fail_grow: bool,
    extra_capacity: usize,
) {
    STATE.with(|s| {
        *s.borrow_mut() = State {
            fail_at: fail,
            null_alloc,
            fail_grow,
            ..Default::default()
        }
    });
    let capacity = tags.len() + extra_capacity;
    let pointer = if capacity == 0 {
        8usize as *mut Key
    } else {
        unsafe { alloc(Layout::from_size_align(capacity * 32, 8).unwrap()).cast::<Key>() }
    };
    for (i, &tag) in tags.iter().enumerate() {
        unsafe {
            pointer.add(i).write(Key([tag, i as u64, 0, 0]));
        }
    }
    let mut it = Iter {
        allocation: pointer,
        cursor: pointer,
        capacity,
        end: unsafe { pointer.add(tags.len()) },
        context: [0; 6],
    };
    let mut out = Output {
        capacity: 999,
        pointer: core::ptr::null_mut(),
        len: 999,
    };
    let result = catch_unwind(AssertUnwindSafe(|| unsafe { collect(&mut out, &mut it) }));
    let accepted: Vec<_> = tags
        .iter()
        .enumerate()
        .filter(|(_, t)| **t != 2)
        .map(|(i, _)| i)
        .collect();
    let first = accepted.first().copied();
    let will_grow = accepted.len() > 4;
    let fail_index = fail.or_else(|| {
        if null_alloc {
            first
        } else if fail_grow && will_grow {
            Some(accepted[4])
        } else {
            None
        }
    });
    let expected_visited = fail_index.map_or(tags.len(), |i| i + 1);
    let outer_advance = first.map_or(expected_visited, |i| (i + 1).min(expected_visited));
    assert_eq!(
        unsafe { it.cursor.offset_from(pointer) },
        outer_advance as isize
    );
    assert_eq!(
        it.context[0],
        first.map_or(expected_visited, |i| (i + 1).min(expected_visited))
            - usize::from(fail.is_some() && fail.unwrap() < first.unwrap_or(tags.len()))
            - usize::from(fail.is_some() && fail == first)
    );
    STATE.with(|s| {
        let s = s.borrow();
        assert_eq!(s.seen, (0..expected_visited as u64).collect::<Vec<_>>());
        let input_frees = s
            .events
            .iter()
            .filter(|e| **e == format!("free:{}", capacity * 32))
            .count();
        // Input sizes in this suite never coincide with output capacities*112.
        assert_eq!(input_frees, usize::from(capacity != 0));
    });
    if fail_index.is_some() {
        assert!(result.is_err());
        assert_eq!(out.len, 999);
        if fail_grow && will_grow || fail.is_some_and(|f| first.is_some_and(|i| f > i)) {
            STATE.with(|s| {
                let s = s.borrow();
                assert_eq!(
                    &s.events[s.events.len() - 2..],
                    &[
                        format!("free:{}", capacity * 32),
                        format!(
                            "free:{}",
                            if fail
                                .is_some_and(|f| tags[..f].iter().filter(|&&t| t != 2).count() > 4)
                            {
                                896
                            } else {
                                448
                            }
                        )
                    ]
                );
            });
        }
    } else {
        assert!(result.is_ok());
        assert_eq!(out.len, accepted.len());
        if accepted.is_empty() {
            assert_eq!((out.capacity, out.pointer as usize), (0, 8));
        }
        for (j, &i) in accepted.iter().enumerate() {
            let row = unsafe { out.pointer.add(j).read() };
            assert_eq!(row.0[0], tags[i]);
            for k in 1..14 {
                assert_eq!(row.0[k], (i as u64) * 37 + k as u64);
            }
        }
        unsafe {
            if out.capacity != 0 {
                release(out.pointer.cast(), out.capacity * 112, 0);
            }
        }
    }
}
#[test]
fn layouts() {
    assert_eq!(core::mem::size_of::<Iter>(), 80);
    assert_eq!(core::mem::size_of::<Row>(), 112);
    assert_eq!(core::mem::size_of::<Key>(), 32);
    assert_eq!(core::mem::size_of::<Output>(), 24);
}
#[test]
fn exhaustive_filters() {
    for n in 0..=9 {
        for mask in 0..(1 << n) {
            let tags: Vec<_> = (0..n)
                .map(|i| if mask >> i & 1 == 0 { 2 } else { 1 })
                .collect();
            run(&tags, None, false, false, 0);
        }
    }
}
#[test]
fn exact_sentinel_and_spare_capacity() {
    for tag in [0, 1, 2, 3, u64::MAX, 1 << 63] {
        run(&[2, tag, 2, tag], None, false, false, 3);
    }
    run(&[], None, false, false, 3);
}
#[test]
fn callback_unwind() {
    for n in 1..=6 {
        for mask in 0..(1 << n) {
            let tags: Vec<_> = (0..n)
                .map(|i| if mask >> i & 1 == 0 { 2 } else { 1 })
                .collect();
            for f in 0..n {
                run(&tags, Some(f), false, false, 0);
            }
        }
    }
}
#[test]
fn allocation_and_growth_unwind() {
    run(&[2, 1, 1], None, true, false, 0);
    run(&[1, 2, 1, 1, 1, 2, 1, 1], None, false, true, 0);
}
