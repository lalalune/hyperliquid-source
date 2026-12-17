include!("../../../../src/evm/tests/spot_dense.rs");
use std::io::BufRead;

fn main() {
    let mut comparisons = 0;
    let mut mismatches = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.splitn(6, ' ');
        let mut number = || fields.next().unwrap().parse::<u64>().unwrap();
        let id = number() as u32;
        let mut image = fixture();
        image.resize(0xc30, 0);
        put(&mut image, 0xc10, BASE);
        put(&mut image, 0xab8, number());
        put(&mut image, 0xad8, number());
        for i in 0..3 {
            put(&mut image, 0x458 + i * 344, 0);
            put(&mut image, 0x460 + i * 344, 1);
        }
        put(&mut image, number() as usize, number());
        put(&mut image, 0x60, 0);
        put(&mut image, 0x18, 0);
        let expected = Some(ReadPrecompileOutput::Error(fields.next().unwrap().into()));
        for rows in [1, 2] {
            put(&mut image, 0xf8, rows);
            put(
                &mut image,
                0xf0,
                if rows == 1 {
                    BASE + 0xaa0
                } else {
                    BASE + 0xa00
                },
            );
            for actual in [run(&image, &[], id), native(&image, id, 2056)] {
                if actual != expected {
                    if mismatches == 0 {
                        println!("first {line} rows={rows} actual={actual:?}");
                    }
                    mismatches += 1;
                }
                comparisons += 1;
            }
        }
    }
    println!("encoded membership mismatches={mismatches} comparisons={comparisons}");
    assert_eq!((mismatches, comparisons), (0, 6192));
}
