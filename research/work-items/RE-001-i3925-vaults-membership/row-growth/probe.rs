use node115_vault_weight_update::Movement;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};
fn main() {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut args = [0; 30];
    while input.read_exact(&mut args).is_ok() {
        let mut ledger = [0; 320];
        let mut rows = [0; 8512];
        let mut table = [0; 592];
        let mut leaf = vec![0; 232];
        input.read_exact(&mut ledger).unwrap();
        input.read_exact(&mut rows).unwrap();
        input.read_exact(&mut table).unwrap();
        input.read_exact(&mut leaf).unwrap();
        let root = u64::from_le_bytes(ledger[296..304].try_into().unwrap());
        let mut nodes = BTreeMap::from([(root, leaf)]);
        let key = args[10..].try_into().unwrap();
        let amount = u64::from_le_bytes(args[2..10].try_into().unwrap());
        let movement = if args[1] == 1 {
            Movement::Credit(key, amount)
        } else {
            Movement::Debit(key, amount)
        };
        let mut report = [0; 16];
        let mut calls = 0;
        let new = u64::from_le_bytes(ledger[104..112].try_into().unwrap()) + 0x6000;
        let result = movement.apply_indexed_growing(
            &mut ledger,
            &mut rows,
            &mut table,
            &mut nodes,
            &[],
            |bytes: usize| {
                report[calls * 8..calls * 8 + 8].copy_from_slice(&bytes.to_le_bytes());
                calls += 1;
                (calls > args[0] as usize).then_some(new)
            },
            |_, _| unreachable!(),
        );
        output
            .write_all(&[match result {
                None => 2,
                Some(x) => x as u8,
            }])
            .unwrap();
        for part in [&report[..], &ledger, &rows, &table, &nodes[&root]] {
            output.write_all(part).unwrap();
        }
    }
}
