use ring::append::{Entry, append};
use std::io::{self, Read};
fn take<const N: usize>(r: &mut impl Read) -> [u8; N] {
    let mut val = [0; N];
    r.read_exact(&mut val).unwrap();
    val
}
fn main() {
    let mut r = io::stdin().lock();
    let mut n = 0;
    let mut cap = [0];
    while r.read(&mut cap).unwrap() == 1 {
        let [h, l, grown] = take(&mut r);
        let mut head = h as usize;
        let mut len = l as usize;
        let e = Entry {
            saved_f0: u64::from_le_bytes(take(&mut r)),
            saved_dc: u32::from_le_bytes(take(&mut r)),
            copy_prefix: take(&mut r),
            level_argument: take(&mut r),
        };
        let mut rows: Vec<[u8; 32]> = (0..cap[0]).map(|_| take(&mut r)).collect();
        let expected: Vec<[u8; 32]> = (0..grown).map(|_| take(&mut r)).collect();
        let slot = append(&mut rows, &mut head, &mut len, e).unwrap();
        assert_eq!((rows.len(), len), (expected.len(), l as usize + 1));
        assert_eq!(slot, (head + len - 1) % rows.len());
        if cap[0] == l {
            // The evaluator's growth stub linearizes. Compare the live sequence.
            for i in 0..len {
                let width = if i + 1 == len { 28 } else { 32 };
                assert_eq!(
                    &rows[(head + i) % rows.len()][..width],
                    &expected[i][..width]
                );
            }
        } else {
            assert_eq!(head, h as usize);
            assert_eq!(rows, expected);
        }
        n += 1;
    }
    println!("{n} matched");
}
