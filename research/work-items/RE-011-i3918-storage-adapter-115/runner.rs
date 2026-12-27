// SPDX-License-Identifier: MIT
// Only newly compiled Rust runs. Synthetic reader results arrive on stdin.
use engine::{Account as DbAccount, Addr, DbError, SlotKey, State, Word};
use load::EvmDb;
use revm_context_interface::{
    journaled_state::{JournalLoadError, account::JournaledAccount, entry::JournalEntry},
    primitives::{Address, AddressMap, HashSet, U256},
    state::{Account, AccountId, EvmStorageSlot, TransactionId},
};
use std::cell::RefCell;
use std::io::{self, BufRead};

#[derive(Default)]
struct Reads {
    address: Addr,
    key: U256,
    account: String,
    value: String,
    order: String,
}

thread_local!(static READS: RefCell<Reads> = RefCell::new(Reads::default()));

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn word(s: &str) -> U256 {
    U256::from_le_bytes(bytes::<32>(s))
}

fn error(tag: &str) -> DbError {
    match tag {
        "err0" => DbError::Empty(0),
        "err1" => DbError::Missing(1),
        "err2" => DbError::Other(anyhow::Error::msg("reader")),
        "err3" => DbError::Backend("reader".into()),
        "err4" => DbError::Decode(vec![0x55; 32]),
        _ => panic!("bad error {tag}"),
    }
}

#[unsafe(no_mangle)]
fn read_account(_: &[u64; 578], who: &Addr) -> Result<Option<DbAccount>, DbError> {
    READS.with_borrow_mut(|r| {
        assert_eq!(r.address, *who);
        r.order.push('a');
        match r.account.as_str() {
            "none" => Ok(None),
            "some" => Ok(Some(DbAccount {
                balance: Word::default(),
                hash: [0; 32],
                nonce: 0,
            })),
            e => Err(error(e)),
        }
    })
}

#[unsafe(no_mangle)]
fn read_slot(_: &[u64; 2], key: &SlotKey) -> Result<Option<Word>, DbError> {
    READS.with_borrow_mut(|r| {
        assert_eq!(r.address, key.address);
        assert_eq!(r.key.into_limbs(), key.slot.0);
        r.order.push('s');
        match r.value.as_str() {
            "none" => Ok(None),
            e if e.starts_with("err") => Err(error(e)),
            s => Ok(Some(Word(word(s).into_limbs()))),
        }
    })
}

fn slot(s: &str) -> Option<EvmStorageSlot> {
    if s == "-" {
        return None;
    }
    let parts: Vec<_> = s.split(',').collect();
    assert_eq!(parts.len(), 4);
    Some(EvmStorageSlot {
        original_value: word(parts[0]),
        present_value: word(parts[1]),
        transaction_id: TransactionId::new(parts[2].parse().unwrap()).unwrap(),
        is_cold: parts[3] == "1",
    })
}

fn main() {
    let state = State([0; 4], [0; 578], [0; 2]);
    let mut db = EvmDb(&state);
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let row: Vec<_> = line.split('\t').collect();
        assert_eq!(row.len(), 15);
        assert_eq!(row[0], count.to_string());
        let address = Address::from(bytes::<20>(row[1]));
        let key = word(row[2]);
        let mut account = Account::default();
        if row[4] == "1" {
            account.mark_created();
        }
        if row[5] == "1" {
            account.info.account_id = AccountId::new(1);
        }
        let mut access_list = AddressMap::<HashSet<U256>>::default();
        if row[6] == "1" {
            let mut set = HashSet::default();
            if row[7] == "1" {
                set.insert(key);
            }
            access_list.insert(address, set);
        }
        if let Some(before) = slot(row[8]) {
            account.storage.insert(key, before);
        }
        READS.set(Reads {
            address: address.into_array(),
            key,
            account: row[9].into(),
            value: row[10].into(),
            order: String::new(),
        });
        let mut journal = Vec::<JournalEntry>::new();
        let mut view = JournaledAccount::new(
            address,
            &mut account,
            &mut journal,
            &mut db,
            &access_list,
            TransactionId::new(1).unwrap(),
        );
        let after = slot(row[14]);
        let actual = match load::load(&mut view, key, row[3] == "1") {
            Ok(res) => {
                assert_eq!(Some(&*res.data), after.as_ref(), "returned slot {count}");
                u8::from(res.is_cold)
            }
            Err(JournalLoadError::ColdLoadSkipped) => 2,
            Err(JournalLoadError::DBError(e)) => match e {},
        };
        assert_eq!(actual.to_string(), row[11], "return {count}");
        let reads = READS.take();
        assert_eq!(
            if reads.order.is_empty() {
                "-"
            } else {
                &reads.order
            },
            row[12],
            "reads {count}"
        );
        assert_eq!(journal.len().to_string(), row[13], "journal {count}");
        if let Some(entry) = journal.first() {
            assert_eq!(
                entry,
                &JournalEntry::StorageWarmed { address, key },
                "journal payload {count}"
            );
        }
        assert_eq!(account.storage.len(), usize::from(after.is_some()));
        assert_eq!(account.storage.get(&key), after.as_ref(), "cache {count}");
        count += 1;
    }
    assert_eq!(count, 4200);
    println!("{count} projected #115 storage loads agreed");
}
