use node115_vault_weight_update::Movement;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};
fn main() {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut args = [0; 29];
    while input.read_exact(&mut args).is_ok() {
        let mut ledger = [0; 320];
        let mut rows = [0; 8512];
        let mut leaf = vec![0; 232];
        input.read_exact(&mut ledger).unwrap();
        input.read_exact(&mut rows).unwrap();
        let size = 1 + usize::from_le_bytes(ledger[128..136].try_into().unwrap());
        let mut table = vec![0; size * 9 + 16];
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
        #[cfg(baseline)]
        {
            let old = movement.apply_indexed_growing(
                &mut ledger,
                &mut rows,
                &mut table,
                &mut nodes,
                &[],
                |_| Some(0x600008000),
                |_, _| unreachable!(),
            );
            out.write_all(&[u8::from(old.is_some())]).unwrap();
        }
        #[cfg(not(baseline))]
        {
            let result = movement
                .apply_resizing(
                    &mut ledger,
                    &mut rows,
                    &mut table,
                    &mut nodes,
                    &[],
                    0x60000b000,
                    |_| Some(0x600008000),
                    |_, _| unreachable!(),
                )
                .unwrap();
            out.write_all(&[result as u8]).unwrap();
            for part in [&ledger[..], &rows, &table, &nodes[&root]] {
                out.write_all(part).unwrap();
            }
        }
    }
}
