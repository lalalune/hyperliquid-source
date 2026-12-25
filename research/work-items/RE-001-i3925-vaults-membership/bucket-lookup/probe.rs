use node115_vault_weight_update::Movement;
use std::io::{self, Read, Write};
fn main() {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut hash = [0; 8];
    while input.read_exact(&mut hash).is_ok() {
        let mut ledger = [0; 136];
        let mut key = [0; 20];
        let mut rows = [0; 456];
        input.read_exact(&mut ledger).unwrap();
        input.read_exact(&mut key).unwrap();
        input.read_exact(&mut rows).unwrap();
        let n = usize::from_le_bytes(ledger[128..].try_into().unwrap()) + 1;
        let mut table = vec![0; 9 * n + 16];
        input.read_exact(&mut table).unwrap();
        let ctrl = usize::from_le_bytes(ledger[120..128].try_into().unwrap());
        let result = Movement::Credit(key, 1).lookup_bucket(
            &ledger,
            &rows,
            &table,
            u64::from_le_bytes(hash),
        );
        let (end, index): (usize, usize) = match result {
            Some(Some((slot, index))) => (ctrl - 8 * slot, index),
            Some(None) => (0, 0),
            None => (usize::MAX, 0),
        };
        out.write_all(&end.to_le_bytes()).unwrap();
        out.write_all(&index.to_le_bytes()).unwrap();
    }
}
