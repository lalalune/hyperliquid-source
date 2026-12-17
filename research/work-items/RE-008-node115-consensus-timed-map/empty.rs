#[test]
fn timeout_after_removal_and_reinsertion() {
    let mut tree = TimedVotes::new();
    for k in 0u8..=255 {
        tree.insert([k; 20], (k as u64, signature(k)));
    }
    for k in 0u8..=255 {
        assert_eq!(tree.remove(&[k; 20]).unwrap().0, k as u64);
    }
    let (mut b, mut c) = sinks();
    timeout_write(&tree, &mut b).unwrap();
    timeout_count(&tree, &mut c).unwrap();
    assert_eq!(b.writer.buf, [55, 0]);
    assert_eq!(c.writer.bytes_written, 2);
    let mut expected = vec![55, 0];
    for (round, wire) in [
        (250, vec![250]),
        (251, vec![251, 251, 0]),
        (u64::MAX, vec![253, 255, 255, 255, 255, 255, 255, 255, 255]),
    ] {
        tree.insert([9; 20], (round, signature(254)));
        expected.push(1);
        expected.extend([9; 20]);
        expected.extend(wire);
        expected.extend(LIMBS);
        expected.push(254);
        timeout_write(&tree, &mut b).unwrap();
        timeout_count(&tree, &mut c).unwrap();
        assert_eq!(b.writer.buf, expected);
        assert_eq!(c.writer.bytes_written, expected.len());
    }
}
