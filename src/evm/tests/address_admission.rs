use evm::system::IntegerReadInput;
use evm::{dispatch_read_precompile, ReadPrecompileOutput as Out, ReadPrecompileProvider};
use std::cell::Cell;

struct Probe<'a> {
    expected: &'a [u8],
    calls: Cell<usize>,
}

impl ReadPrecompileProvider for Probe<'_> {
    fn query_read_precompile(
        &self,
        _: u16,
        input: &[u8],
        integer: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(input, self.expected);
        assert_eq!(integer, None);
        self.calls.set(self.calls.get() + 1);
        Err("provider reached".into())
    }
}

#[test]
fn inline_address_admission() {
    let mut failures = 0;
    let mut cases = 0;
    for id in [0x0803, 0x0804, 0x0805, 0x0810] {
        let mut check = |bytes: &[u8], valid: bool| {
            let cost = 1000 + 33 * bytes.len() as u64;
            for gas in [cost - 1, cost, u64::MAX] {
                let probe = Probe {
                    expected: bytes,
                    calls: Cell::new(0),
                };
                let (expected, calls) = if gas < cost || bytes.len() > 2000 {
                    (Out::OutOfGas, 0)
                } else if valid {
                    (Out::Error("provider reached".into()), 1)
                } else {
                    (Out::Error("Invalid input".into()), 0)
                };
                let got = dispatch_read_precompile(id, bytes, gas, &probe);
                cases += 1;
                if (got, probe.calls.get()) != (expected, calls) {
                    failures += 1;
                }
            }
        };
        for len in 0..32 {
            check(&[0; 32][..len], false);
        }
        for len in [32, 33, 63, 64, 2000, 2001] {
            let mut input = vec![0xff; len];
            input[..32].fill(0);
            check(&input, true);
            for bit in 0..256 {
                input[bit / 8] ^= 1 << (bit % 8);
                check(&input, bit >= 96);
                input[bit / 8] ^= 1 << (bit % 8);
            }
        }
    }
    println!("{cases} dispatches, {failures} mismatched outcomes or call counts");
    assert_eq!(failures, 0);
}
