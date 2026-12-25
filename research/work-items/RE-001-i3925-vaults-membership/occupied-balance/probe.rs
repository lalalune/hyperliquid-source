use node115_vault_weight_update::Movement;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

fn main() {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut kind = [0];
    while input.read_exact(&mut kind).is_ok() {
        let mut ledger = [0; 0x140];
        let mut key = [0; 20];
        input.read_exact(&mut ledger).unwrap();
        input.read_exact(&mut key).unwrap();
        let mut args = [0; 9];
        let mut rows = [0; 456];
        input.read_exact(&mut args).unwrap();
        input.read_exact(&mut rows).unwrap();
        let amount = u64::from_le_bytes(args[1..].try_into().unwrap());
        let mut nodes = BTreeMap::new();
        let mut spare = Vec::new();
        let mut count = [0];
        input.read_exact(&mut count).unwrap();
        for _ in 0..count[0] {
            let mut header = [0; 10];
            input.read_exact(&mut header).unwrap();
            let addr = u64::from_le_bytes(header[..8].try_into().unwrap());
            let mut data = vec![0; if header[8] == 0 { 232 } else { 328 }];
            input.read_exact(&mut data).unwrap();
            if header[9] != 0 {
                spare.push(addr);
            }
            nodes.insert(addr, data);
        }
        let movement = if kind[0] == 0 {
            Movement::Debit(key, amount)
        } else {
            Movement::Credit(key, amount)
        };
        let mut report = [0; 17];
        let changed = movement
            .apply_occupied(
                &mut ledger,
                &mut rows,
                args[0] as usize,
                &mut nodes,
                &spare,
                |old, len| {
                    assert_eq!(report[0], 0);
                    report[0] = 1;
                    report[1..9].copy_from_slice(&old.to_le_bytes());
                    report[9..].copy_from_slice(&len.to_le_bytes());
                },
            )
            .unwrap();
        output.write_all(&report).unwrap();
        output.write_all(&rows).unwrap();
        output.write_all(&[changed as u8]).unwrap();
        output.write_all(&ledger).unwrap();
        for node in nodes.values() {
            output.write_all(node).unwrap();
        }
    }
}
