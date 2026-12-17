use evm::precompiles::*;
fn main() {
    let mut checked = 0;
    let mut failed = 0;
    let mut thin = vec![0; 0x88];
    thin[16..24].copy_from_slice(&0x1040u64.to_le_bytes());
    thin[0x60] = 2;
    for line in std::fs::read_to_string(std::env::args().nth(1).unwrap())
        .unwrap()
        .lines()
    {
        let mut fields = line.splitn(5, ' ');
        let n: usize = fields.next().unwrap().parse().unwrap();
        let id: u32 = fields.next().unwrap().parse().unwrap();
        let gas = fields.next().unwrap().parse().unwrap();
        let spot = fields.next().unwrap();
        let expected = fields.next().unwrap();
        let mut data = vec![0; n];
        if n >= 32 {
            data[28..32].copy_from_slice(&id.to_be_bytes());
            data[32..].fill(255);
        }
        // A reached book requires absent bytes, even below the final gas bound.
        // Encoded lookup also needs the absent maps.
        let want = if spot != "-" || expected == "Invalid spot" {
            None
        } else if expected == "oog" {
            Some(ReadPrecompileOutput::OutOfGas)
        } else {
            Some(ReadPrecompileOutput::Error(expected.into()))
        };
        for (image, state) in [(&[][..], 0), (&thin[..], 0x1040)] {
            let mut result = want.clone();
            if !image.is_empty() && (2..10000).contains(&id) {
                result = Some(ReadPrecompileOutput::Error(format!(
                    "Spot asset {id} is out of range."
                )));
            }
            let snapshot = SpotSnapshot {
                image,
                base: 0x1000,
                state,
            };
            for actual in [
                snapshot.execute(&data, gas, &[]),
                SpotSnapshot::execute_context(image, 0x1000, 0x1000, &data, gas),
            ] {
                checked += 1;
                if actual != result {
                    if failed == 0 {
                        println!("first mismatch {line} got {actual:?} expected {result:?}");
                    }
                    failed += 1;
                }
            }
        }
    }
    println!("{checked} snapshot comparisons, {failed} mismatches");
    assert_eq!(checked, 76176);
    assert_eq!(failed, 0);
}
