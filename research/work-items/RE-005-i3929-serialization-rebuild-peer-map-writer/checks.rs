use size_model::{VecWriter, Writer};
fn main() {
    let mut cases = 0;
    // Four-byte address followed by one-byte flag: zero/exact/short/spare capacity,
    // existing prefixes, and enough repetitions to exercise repeated growth.
    for capacity in [0, 1, 3, 4, 5, 6, 8, 15, 16, 31, 32, 64, 257] {
        for prefix in [0, 1, 3, 4, 7, 16, 63] {
            for rows in [0, 1, 2, 11, 12, 64, 65, 250, 251, 256] {
                let mut w=VecWriter { inner: Vec::with_capacity(capacity) };
                let mut expected=vec![0xa5;prefix];
                assert!(w.write(&expected).is_ok());
                for n in 0..rows {
                    let key=(n as u32).to_le_bytes(); let flag=[(n % 2) as u8];
                    assert!(w.write(&key).is_ok()); expected.extend_from_slice(&key);
                    assert_eq!(w.inner,expected);
                    assert!(w.write(&flag).is_ok()); expected.extend_from_slice(&flag);
                    assert_eq!(w.inner,expected);
                }
                assert!(w.write(&[]).is_ok()); assert_eq!(w.inner,expected);
                assert!(w.inner.len()<=w.inner.capacity()); cases+=1;
            }
        }
    }
    // Expose overlap/offset mistakes with all byte values and a retained prefix.
    let mut w=VecWriter { inner: vec![0xa5;3] };
    let all:Vec<u8>=(0..=255).collect();
    assert!(w.write(&all).is_ok()); assert_eq!(&w.inner[..3], &[0xa5;3]);
    assert_eq!(&w.inner[3..],all);
    println!("PASS {} append-capacity fixtures and all-byte copy; no target execution",cases+1);
}
