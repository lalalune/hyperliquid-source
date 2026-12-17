include!("../../../../src/evm/tests/spot_dense.rs");
use std::io::BufRead;

fn main() {
    let mut comparisons = 0;
    let mut mismatches = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.splitn(7, ' ');
        let mut number = || fields.next().unwrap().parse::<u64>().unwrap();
        let id = number() as u32;
        let mut image = fixture();
        image.resize(0xc30, 0);
        put(&mut image, 0xc10, BASE);
        put(&mut image, 0xf0, BASE + 0xaa0);
        put(&mut image, 0xf8, 1);
        put(&mut image, 0xb38, u64::from(id - 100_000_000) / 10);
        put(&mut image, 0xab8, number());
        put(&mut image, 0xad8, number());
        put(&mut image, 0x300, number());
        put(&mut image, 0x68, 1);
        put(&mut image, 0x908, number());
        put(&mut image, 0x910, number());
        put(&mut image, 0x888, 0);
        // Token zero has an unavailable singleton payload.
        put(&mut image, 0x460, 1);
        let expected = Some(ReadPrecompileOutput::Error(fields.next().unwrap().into()));
        for actual in [run(&image, &[], id), native(&image, id, 2056)] {
            if actual != expected {
                if mismatches == 0 {
                    println!("first {line} actual={actual:?}");
                }
                mismatches += 1;
            }
            comparisons += 1;
        }
    }
    println!("reverse mismatches={mismatches} comparisons={comparisons}");
    assert!(comparisons > 6000);
    assert_eq!(mismatches, 0);
}
