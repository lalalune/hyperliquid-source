use evm::{
    dispatch_read_precompile, system::IntegerReadInput, ReadPrecompileOutput as R,
    ReadPrecompileProvider,
};
use std::cell::Cell;
#[derive(Default)]
struct Probe(Cell<Option<Option<IntegerReadInput>>>);
impl ReadPrecompileProvider for Probe {
    fn query_read_precompile(
        &self,
        _: u16,
        _: &[u8],
        value: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        assert!(self.0.replace(Some(value)).is_none());
        Err("reached".into())
    }
}
fn main() {
    let mut failed = 0;
    for line in std::fs::read_to_string(std::env::args().nth(1).unwrap())
        .unwrap()
        .lines()
    {
        let mut parts = line.splitn(3, ' ');
        let key = u16::from_str_radix(parts.next().unwrap(), 16).unwrap();
        let width = match parts.next().unwrap() {
            "(address,uint16)" => 2,
            "(address,uint32)" => 4,
            _ => panic!(),
        };
        let error = R::Error(parts.next().unwrap().into());
        let mut checks = 0;
        let mut wrong = 0;
        let mut calls = 0;
        let mut test = |b: &[u8]| {
            let first = 1000 + 33 * b.len() as u64;
            for gas in [first - 1, first, u64::MAX] {
                let probe = Probe::default();
                let expected = if gas < first || b.len() > 2000 {
                    (R::OutOfGas, None)
                } else if b.len() < 64 || b[..12].iter().chain(&b[32..64 - width]).any(|x| *x != 0)
                {
                    (error.clone(), None)
                } else {
                    calls += 1;
                    let value = b[64 - width..64]
                        .iter()
                        .fold(0u64, |x, y| x * 256 + u64::from(*y));
                    (
                        R::Error("reached".into()),
                        Some(Some(IntegerReadInput::AddressAndValue(
                            b[12..32].try_into().unwrap(),
                            value,
                        ))),
                    )
                };
                let got = (dispatch_read_precompile(key, b, gas, &probe), probe.0.get());
                checks += 1;
                if got != expected {
                    if wrong == 0 {
                        println!("{key:x} len={} {got:?} expected {expected:?}", b.len());
                    }
                    wrong += 1;
                }
            }
        };
        for n in 0..64 {
            test(&vec![255; n]);
        }
        for n in [64, 65, 2000, 2001] {
            let mut b = vec![255; n];
            b[..12].fill(0);
            b[32..64 - width].fill(0);
            test(&b);
        }
        for i in 0..65 {
            let mut b = [0; 65];
            for j in 0..256 {
                b[i] = j as u8;
                test(&b);
            }
        }
        println!("{key:x} checks={checks} expected_calls={calls} mismatches={wrong}");
        failed += wrong;
    }
    assert_eq!(failed, 0);
}
