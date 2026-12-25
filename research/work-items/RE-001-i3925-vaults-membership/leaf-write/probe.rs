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
            Movement::Debit(key, 3)
        } else {
            Movement::Credit(key, 3)
        };
        let changed = movement
            .insert_membership(&mut ledger, &mut nodes, &spare)
            .unwrap();
        output.write_all(&[changed as u8]).unwrap();
        output.write_all(&ledger).unwrap();
        for node in nodes.values() {
            output.write_all(node).unwrap();
        }
    }
}
