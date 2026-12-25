// MIT. Start at the admitted transfer boundary with synthetic inputs.
use node115_vault_weight_update::{LedgerEvent, Movement, SettlementEvent, Transfer};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};
fn main() {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut ledger = [0; 1200];
    while input.read_exact(&mut ledger).is_ok() {
        let mut rows = [0; 608];
        let mut table = vec![0; 592];
        let mut leaf = vec![0; 232];
        let mut source = [0; 20];
        let mut vault = [0; 20];
        let mut amount = [0; 8];
        for part in [
            &mut rows[..],
            &mut table,
            &mut leaf,
            &mut source,
            &mut vault,
            &mut amount,
        ] {
            input.read_exact(part).unwrap();
        }
        let root = u64::from_le_bytes(ledger[296..304].try_into().unwrap());
        let mut nodes = BTreeMap::from([(root, leaf)]);
        let token = Transfer {
            source,
            vault,
            leader: source,
            delta: i64::from_le_bytes(amount),
            mode: 0,
            policy: 1,
            flags: 0,
            children: &[],
        }
        .admit(
            &BTreeMap::new(),
            [false; 2],
            |_| Ok::<_, ()>(0),
            |_| u64::MAX,
            |_| unreachable!(),
        )
        .unwrap();
        let mut events = Vec::new();
        let result = token.move_packed(&mut ledger, &mut rows, &mut table, &mut nodes, |e| {
            events.push(match e {
                LedgerEvent::RowOverflow(Movement::Debit(..)) => 1,
                LedgerEvent::Settlement(SettlementEvent::DebitOverflow) => 2,
                LedgerEvent::RowOverflow(Movement::Credit(..)) => 3,
                _ => unreachable!(),
            })
        });
        assert!(result.is_ok());
        events.resize(3, 0);
        out.write_all(&events).unwrap();
        for part in [&ledger[..], &rows, &table, &nodes[&root]] {
            out.write_all(part).unwrap();
        }
    }
}
