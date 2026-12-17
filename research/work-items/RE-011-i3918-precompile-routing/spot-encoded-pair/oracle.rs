include!("../../../../src/evm/tests/spot_dense.rs");
use std::io::BufRead;

fn main() {
    let mut comparisons = 0;
    let mut mismatches = 0;
    let mut image = fixture();
    image.resize(0xc30, 0);
    put(&mut image, 0xc10, BASE);
    put(&mut image, 0x60, 0);
    put(&mut image, 0x30, 0);
    put(&mut image, 0x18, 0);
    put(&mut image, 0xa98, 1 << 63);
    put(&mut image, 0xb38, u64::MAX);
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (id, error) = line.split_once(' ').unwrap();
        let id = id.parse().unwrap();
        let expected = Some(ReadPrecompileOutput::Error(error.into()));
        for count in 0..=2 {
            put(&mut image, 0xf8, count);
            for actual in [run(&image, &[], id), native(&image, id, 2056)] {
                if actual != expected {
                    if mismatches == 0 {
                        println!("first id={id} count={count} expected={expected:?} actual={actual:?}");
                    }
                    mismatches += 1;
                }
                comparisons += 1;
            }
        }
    }
    println!("encoded pair mismatches={mismatches} comparisons={comparisons}");
    assert_eq!((mismatches, comparisons), (0, 24000));
}
