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
    exercise(&[0x0803, 0x0804, 0x0805, 0x0810], 32, |_, bit| bit >= 96);
}

#[test]
fn inline_tuple_admission() {
    exercise(&[0x0802, 0x080f], 64, |id, bit| {
        let first_payload = if id == 0x0802 { 96 } else { 224 };
        (first_payload..256).contains(&bit) || bit >= 352
    });
}

fn exercise(ids: &[u16], size: usize, payload: impl Fn(u16, usize) -> bool) {
    let mut failures = 0;
    let mut cases = 0;
    for &id in ids {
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
        for len in 0..size {
            check(&[0; 64][..len], false);
        }
        for len in [size, size + 1, 2 * size - 1, 2 * size, 2000, 2001] {
            let mut input = vec![0xff; len];
            input[..size].fill(0);
            check(&input, true);
            for bit in 0..size * 8 {
                input[bit / 8] ^= 1 << (bit % 8);
                check(&input, payload(id, bit));
                input[bit / 8] ^= 1 << (bit % 8);
            }
        }
    }
    println!("{cases} dispatches, {failures} mismatched outcomes or call counts");
    assert_eq!(failures, 0);
}
