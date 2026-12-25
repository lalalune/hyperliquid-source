// MIT. Reuse all detached storage across the sequence.
use node115_vault_weight_update::Movement;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};
fn main() {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut ledger = [0; 320];
    while input.read_exact(&mut ledger).is_ok() {
        let mut rows = [0; 608];
        let mut table = vec![0; 592];
        let mut leaf = vec![0; 232];
        input.read_exact(&mut rows).unwrap();
        input.read_exact(&mut table).unwrap();
        input.read_exact(&mut leaf).unwrap();
        let root = u64::from_le_bytes(ledger[296..304].try_into().unwrap());
        let mut nodes = BTreeMap::from([(root, leaf)]);
        for _ in 0..6 {
            let mut args = [0; 29];
            input.read_exact(&mut args).unwrap();
            let key = args[9..].try_into().unwrap();
            let n = u64::from_le_bytes(args[1..9].try_into().unwrap());
            let m = if args[0] == 0 {
                Movement::Debit(key, n)
            } else {
                Movement::Credit(key, n)
            };
            let inserted = m
                .apply_resizing(
                    &mut ledger,
                    &mut rows,
                    &mut table,
                    &mut nodes,
                    &[],
                    0,
                    |_| unreachable!(),
                    |_, _| unreachable!(),
                )
                .unwrap();
            output.write_all(&[inserted as u8]).unwrap();
            for part in [&ledger[..], &rows, &table, &nodes[&root]] {
                output.write_all(part).unwrap();
            }
        }
    }
}
