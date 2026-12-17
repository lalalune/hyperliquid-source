use evm::{
    dispatch_read_precompile, system::IntegerReadInput, ReadPrecompileOutput as R,
    ReadPrecompileProvider,
};
use std::cell::Cell;
struct Probe(Cell<usize>);
impl ReadPrecompileProvider for Probe {
    fn query_read_precompile(
        &self,
        key: u16,
        input: &[u8],
        decoded: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        assert!(decoded.is_some());
        self.0.set(self.0.get() + 1);
        Err(format!("provider {key} {}", input.len()))
    }
}
fn main() {
    let provider = Probe(Cell::new(0));
    let mut failures = 0;
    let mut checks = 0;
    let mut valid = 0;
    for row in std::fs::read_to_string(std::env::args().nth(1).unwrap())
        .unwrap()
        .lines()
    {
        let mut fields = row.splitn(3, ' ');
        let key = u16::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let schema = fields.next().unwrap();
        let error = R::Error(fields.next().unwrap().into());
        let size = if schema.contains(',') { 64 } else { 32 };
        let mut test = |input: &[u8], ok: bool| {
            let first = 1000 + 33 * input.len() as u64;
            for g in [first - 1, first, u64::MAX] {
                let before = provider.0.get();
                let admitted = g >= first && input.len() <= 2000;
                let want = if !admitted {
                    R::OutOfGas
                } else if ok {
                    valid += 1;
                    R::Error(format!("provider {key} {}", input.len()))
                } else {
                    error.clone()
                };
                let got = dispatch_read_precompile(key, input, g, &provider);
                assert_eq!(provider.0.get() - before, usize::from(admitted && ok));
                checks += 1;
                if got != want {
                    if failures < 2 {
                        println!("{key:04x} len={} {got:?} expected {want:?}", input.len());
                    }
                    failures += 1;
                }
            }
        };
        for n in 0..size {
            test(&vec![255; n], false);
        }
        for i in 0..=size {
            let padding = match schema {
                "(uint32)" => i < 28,
                "(uint64)" => i < 24,
                "(address,uint64)" => i < 12 || (32..56).contains(&i),
                _ => panic!(),
            };
            for byte in 0..=255 {
                let mut input = vec![0; size + 1];
                input[i] = byte;
                test(&input, !padding || byte == 0);
            }
        }
        for n in [size, 2000, 2001] {
            test(&vec![0; n], true);
            test(&vec![255; n], false);
        }
    }
    println!("checks={checks} mismatches={failures} provider_calls={valid}");
    assert_eq!(failures, 0);
}
