use node115_raw_hex_decoder::buffer::array_buffer;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let n: usize = line.unwrap().parse().unwrap();
        let mut out = [91, 92, 93, 94];
        let bytes = (0..n).map(|i| Ok(i as u8));
        let result = array_buffer(bytes.clone(), &mut out, 88).unwrap();
        assert!(result.bytes.iter().copied().eq((0..n).map(|i| i as u8)));
        let cap = result.bytes.capacity();
        if n > 0 {
            let p = result.bytes.as_ptr() as u64;
            assert_eq!(out[1], p);
            out[1] = p & 1;
            if let Some(meta) = result.shared {
                assert_eq!(meta, [p, cap as u64, 1]);
                assert_eq!(out[3], 88);
            } else {
                assert_eq!(out[3], p | 1);
                out[3] = 1;
            }
        } else {
            assert!(result.shared.is_none());
        }
        let mut failure = [91, 92, 93, 94];
        let bad = bytes
            .chain([Err(77)])
            .chain(std::iter::from_fn(|| panic!("read past first error")));
        let err = array_buffer(bad, &mut failure, 88).unwrap_err();
        assert_eq!(failure, [0, 77, 93, 94]);
        assert_eq!(err.error_address, 77);
        assert_ne!(err.released, Some(0));
        println!(
            "{n} {cap} {} {} {} {} {} {}",
            out[0],
            out[1],
            out[2],
            out[3],
            result.shared.is_some() as u8,
            err.released.unwrap_or(0)
        );
    }
}
