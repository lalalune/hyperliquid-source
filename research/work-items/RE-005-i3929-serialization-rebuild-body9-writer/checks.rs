// MIT. Tests execute only newly compiled Rust. Opaque helper stubs are not exercised.
#[test]
fn prefix_branches_and_layout() {
    use super::{m_body9::Body9, m_types::*, *};
    assert_eq!(std::mem::size_of::<Body9>(), 376);
    assert_eq!(std::mem::size_of::<PairTail>(), 56);
    assert_eq!(std::mem::offset_of!(PairRecInner, c), 128);
    fn check(v: Body9, expected: &[u8]) {
        for capacity in [0, 3, expected.len() + 3, expected.len() + 35] {
            let mut inner = Vec::with_capacity(capacity);
            inner.extend_from_slice(&[91, 92, 93]);
            let mut e = VecEnc { config: [0, 0], writer: VecWriter { inner } };
            assert!(go(&v, &mut e).is_ok());
            assert_eq!(&e.writer.inner[..3], &[91, 92, 93]);
            assert_eq!(&e.writer.inner[3..], expected);
        }
    }
    let cases: &[(usize, &[u8])] = &[
        (0, &[0]), (1, &[1]), (249, &[249]), (250, &[250]),
        (251, &[251,251,0]), (252, &[251,252,0]),
        (65535, &[251,255,255]), (65536, &[252,0,0,1,0]),
        (u32::MAX as usize, &[252,255,255,255,255]),
        (u32::MAX as usize+1, &[253,0,0,0,0,1,0,0,0]),
        (usize::MAX, &[253,255,255,255,255,255,255,255,255]),
    ];
    for &(n, prefix) in cases {
        let h = std::array::from_fn(|i| (i as u8).wrapping_mul(13));
        let mut expected = vec![8]; expected.extend_from_slice(prefix); expected.extend_from_slice(&h);
        check(Body9::V8(HashNum { n, h }), &expected);
        if n <= 65536 {
            let bytes: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(17)).collect();
            let mut expected = vec![7]; expected.extend_from_slice(prefix); expected.extend_from_slice(&bytes);
            check(Body9::V7(Arc::new(bytes)), &expected);
        }
    }
    println!("PASS 11 integer boundaries + 8 byte-vector lengths, each under 4 capacity states");
}
