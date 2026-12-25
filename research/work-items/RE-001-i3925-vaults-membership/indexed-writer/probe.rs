use node115_vault_weight_update::Movement;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};
fn main() {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut args = [0; 29];
    while input.read_exact(&mut args).is_ok() {
        let mut ledger = [0; 320];
        let mut rows = [0; 456];
        let mut table = [0; 592];
        let mut leaf = vec![0; 232];
        input.read_exact(&mut ledger).unwrap();
        input.read_exact(&mut rows).unwrap();
        input.read_exact(&mut table).unwrap();
        input.read_exact(&mut leaf).unwrap();
        let root = u64::from_le_bytes(ledger[296..304].try_into().unwrap());
        let mut nodes = BTreeMap::from([(root, leaf)]);
        let key = args[9..].try_into().unwrap();
        let amount = u64::from_le_bytes(args[1..9].try_into().unwrap());
        let movement = if args[0] == 1 {
            Movement::Credit(key, amount)
        } else {
            Movement::Debit(key, amount)
        };
        let mut report = [0; 17];
        let result = movement.apply_indexed_occupied(
            &mut ledger,
            &mut rows,
            &table,
            &mut nodes,
            &[],
            |old, len| {
                report[0] = 1;
                report[1..9].copy_from_slice(&old.to_le_bytes());
                report[9..].copy_from_slice(&len.to_le_bytes());
            },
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
