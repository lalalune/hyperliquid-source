// MIT. Logical rows in physical deque slots. Padding is never part of the input.
#![forbid(unsafe_code)]
use action_wire::{
    user::{ContainerMode, L1Action, NamedAction},
    Address,
};
use std::io::{self, BufRead};

#[derive(Clone, Copy, Default)]
struct Row {
    address: Address,
    info: [u8; 29],
}

struct Users {
    slots: Vec<Row>,
    head: usize,
    len: usize,
}

impl Users {
    fn slot(&self, index: usize) -> usize {
        (self.head + index) % self.slots.len()
    }

    // The caller provides a sorted small map with spare capacity.
    fn modify(&mut self, signer: Address, enabled: bool, change: Option<bool>) -> Result<(), u16> {
        if !enabled {
            return Err(0x92);
        }
        let Some(on) = change else { return Ok(()) };
        let mut index = 0;
        while index < self.len && self.slots[self.slot(index)].address < signer {
            index += 1;
        }
        if index == self.len || self.slots[self.slot(index)].address != signer {
            assert!(self.len < 64 && self.len < self.slots.len());
            if index <= self.len - index {
                let next = (self.head + self.slots.len() - 1) % self.slots.len();
                for i in 0..index {
                    let dest = (next + i) % self.slots.len();
                    self.slots[dest] = self.slots[self.slot(i)];
                }
                self.head = next;
            } else {
                for i in (index..self.len).rev() {
                    let dest = self.slot(i + 1);
                    self.slots[dest] = self.slots[self.slot(i)];
                }
            }
            let mut row = Row {
                address: signer,
                ..Default::default()
            };
            row.info[16..20].copy_from_slice(&0xf6401au32.to_le_bytes());
            let pos = self.slot(index);
            self.slots[pos] = row;
            self.len += 1;
        }
        let pos = self.slot(index);
        self.slots[pos].info[28] = on.into();
        Ok(())
    }

    fn apply_wire(
        &mut self,
        signer: Address,
        enabled: bool,
        bytes: &[u8],
    ) -> Option<Result<(), u16>> {
        let L1Action::EvmUserModify { using_big_blocks } =
            NamedAction::parse(bytes)?.l1_action()?
        else {
            return None;
        };
        Some(self.modify(signer, enabled, Some(using_big_blocks)))
    }
}

fn unpack<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut num = || fields.next().unwrap().parse::<usize>().unwrap();
        let mut users = Users {
            slots: vec![Row::default(); num()],
            head: num(),
            len: num(),
        };
        let enabled = num() != 0;
        let payload = num();
        let signer = unpack(fields.next().unwrap());
        for i in 0..users.len {
            let row = fields.next().unwrap();
            let j = users.slot(i);
            users.slots[j] = Row {
                address: unpack(&row[..40]),
                info: unpack(&row[40..]),
            };
        }
        assert!(fields.next().is_none());
        let result = match payload {
            0 | 1 => {
                let wire = L1Action::EvmUserModify {
                    using_big_blocks: payload == 1,
                }
                .encode(ContainerMode::Map)
                .unwrap();
                assert!(users
                    .apply_wire(signer, enabled, &wire[..wire.len() - 1])
                    .is_none());
                users.apply_wire(signer, enabled, &wire).unwrap()
            }
            2 => users.modify(signer, enabled, None),
            _ => panic!("invalid internal option"),
        };
        print!("{} {} {}", result.err().unwrap_or(0), users.head, users.len);
        for i in 0..users.len {
            let row = users.slots[users.slot(i)];
            print!(" ");
            for b in row.address.into_iter().chain(row.info) {
                print!("{b:02x}");
            }
        }
        println!();
    }
}
