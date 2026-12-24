use node115_vault_weight_update::reserve::resize_index;
use std::io::{self, Read, Write};
fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut data = input.as_slice();
    while !data.is_empty() {
        let mut ledger = [0; 152];
        data.read_exact(&mut ledger).unwrap();
        let word = |i| usize::from_le_bytes(ledger[i..i + 8].try_into().unwrap());
        let mut rows = vec![0; word(112) * 152];
        let mut table = vec![0; (word(128) + 1) * 9 + 16];
        data.read_exact(&mut rows).unwrap();
        data.read_exact(&mut table).unwrap();
        resize_index(&mut ledger, &rows, &mut table, 0x600008000).unwrap();
        io::stdout().write_all(&ledger).unwrap();
        io::stdout().write_all(&table).unwrap();
    }
}
