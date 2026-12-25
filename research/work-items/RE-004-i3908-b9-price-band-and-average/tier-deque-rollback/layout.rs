// SPDX-License-Identifier: MIT
#[test]
fn tier_deque_layout() {
    let mut paths = [0usize; 4];
    let mut undo = [0usize; 3];
    for cap in (1..=16).chain([63, 64, 65]) {
        for old in 0..cap {
            for len in 0..=cap {
                let mut original = VecDeque::with_capacity(cap);
                for i in 0..old + len {
                    original.push_back((i as u64, Row {
                        leverage: NonZeroU8::MIN, deduction: !(i as u64), upper: None,
                    }));
                    if i < old {
                        original.pop_front();
                    }
                }
                assert_eq!(original.as_slices().0.len(), len.min(cap - old));
                for floor in [0, len, cap / 2, cap - 1, cap, cap + 1] {
                    // Recreate the same physical layout. Clone can make it contiguous.
                    let mut d = VecDeque::with_capacity(cap);
                    for _ in 0..old {
                        d.push_back((0, Row {
                            leverage: NonZeroU8::MIN, deduction: 0, upper: None,
                        }));
                        d.pop_front();
                    }
                    for (key, row) in &original {
                        d.push_back((*key, Row {
                            leverage: row.leverage, deduction: row.deduction, upper: row.upper,
                        }));
                    }
                    let n = cap.min(len.max(floor));
                    let mut slots = vec![usize::MAX; cap];
                    for i in 0..len {
                        slots[(old + i) % cap] = i;
                    }
                    let (head, path) = if n == cap || len == 0 || old + len <= n {
                        (if len == 0 { 0 } else { old }, 0)
                    } else if old + len > cap {
                        let start = n - (cap - old);
                        slots.copy_within(old..cap, start);
                        (start, 1)
                    } else if old >= n {
                        slots.copy_within(old..old + len, 0);
                        (0, 2)
                    } else {
                        slots.copy_within(n..old + len, 0);
                        (old, 3)
                    };
                    paths[path] += 1;
                    trim(&mut d, floor);
                    assert_eq!(d.capacity(), n);
                    assert_eq!(d.as_slices().0.len(), len.min(n - head));
                    assert_eq!(d.len(), len);
                    for (i, (key, row)) in d.iter().enumerate() {
                        assert_eq!(slots[(head + i) % n], i);
                        assert_eq!(*key, (old + i) as u64);
                        assert_eq!(row.deduction, !*key);
                    }
                    if n == cap || n == 0 {
                        continue;
                    }
                    // Simulate guard drop with the original allocation still live.
                    let mut restored = head;
                    if head <= n - len {
                        undo[0] += 1;
                    } else {
                        let suffix = n - head;
                        let prefix = len - suffix;
                        if prefix <= suffix.min(cap - n) {
                            slots.copy_within(0..prefix, n);
                            undo[1] += 1;
                        } else {
                            slots.copy_within(head..n, old);
                            restored = old;
                            undo[2] += 1;
                        }
                    }
                    for i in 0..len {
                        assert_eq!(slots[(restored + i) % cap], i);
                    }
                }
            }
        }
    }
    assert!(paths.iter().all(|&n| n > 0) && undo.iter().all(|&n| n > 0));
    println!("layouts={paths:?} rollback={undo:?}");
}
