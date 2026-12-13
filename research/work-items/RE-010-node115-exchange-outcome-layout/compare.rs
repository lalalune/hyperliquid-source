//! Replay the object probe using only independent input fields.
#![forbid(unsafe_code)]
use conversion::{self as abi, Address, Input, Large, Owner, Small};
use std::collections::BTreeMap;
use std::io::{self, BufRead};

fn decode<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn owner<const GAP: usize>(paused: bool, affected: BTreeMap<Address, ()>) -> Owner<GAP> {
    Owner {
        prefix: [0; 0x2a8],
        paused,
        rest: [0; GAP],
        affected,
    }
}

fn state<const GAP: usize>(value: &Owner<GAP>) {
    print!(" {}", u8::from(value.paused));
    match diagnostic::take() {
        Some(code) => print!(" 1 {code}"),
        None => print!(" 0"),
    }
    print!(" {}", value.affected.len());
    for address in value.affected.keys() {
        print!(" {}", hex(address));
    }
    println!();
}

fn main() {
    assert_eq!(std::mem::offset_of!(Small, affected), 0xb78);
    assert_eq!(std::mem::offset_of!(Large, affected), 0x16e8);
    assert_eq!(std::mem::size_of::<abi::Prepared>(), 112);
    assert_eq!(std::mem::size_of::<abi::Executed>(), 128);
    let mut map = BTreeMap::new();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let entry = fields.next().unwrap();
        let record = fields.next().unwrap();
        if entry == "insert" {
            let duplicate = abi::insert(&mut map, &mut decode(record)).is_some();
            println!("{} {}", u8::from(duplicate), map.len());
            continue;
        }
        let paused = fields.next().unwrap() == "1";
        let address = fields.next().unwrap();
        let who = if address == "-" {
            Input {
                tag: 0,
                address: [0xaa; 20],
            }
        } else {
            Input {
                tag: 1,
                address: decode(address),
            }
        };
        let initial = fields.map(|key| (decode(key), ())).collect();
        let mut reply = abi::Reply {
            tag: [0xa5; 2],
            opaque: [0xa5; 110],
        };
        if entry == "0x555d150" {
            let mut large: Large = owner(paused, initial);
            let out = (abi::LARGE)(&mut reply, &mut large, &who, record.parse().unwrap());
            print!("{}", u16::from_le_bytes(out.tag));
            state(&large);
            continue;
        }
        let mut small: Small = owner(paused, initial);
        match entry {
            "0x555d0a0" => {
                let out = (abi::SMALL)(&mut reply, &mut small, &who, record.parse().unwrap());
                print!("{}", u16::from_le_bytes(out.tag));
            }
            "0x2c269b0" => {
                let out = abi::user(&mut reply, &mut small, &who, decode::<1>(record)[0]);
                print!("{}", u16::from_le_bytes(out.tag));
            }
            "0x2c267b0" => {
                let rec = abi::Preparation {
                    tag: u32::from_le_bytes(decode(&record[..8])),
                    data: decode(&record[8..]),
                };
                let mut result = abi::Prepared {
                    tag: [0xa5; 2],
                    prefix: [0xa5; 6],
                    body: abi::Preparation {
                        tag: 0,
                        data: [0; 76],
                    },
                    tail: [0xa5; 24],
                };
                let out = abi::prepare(&mut result, &mut small, &who, rec);
                let tag = u16::from_le_bytes(out.tag);
                print!("{tag}");
                if tag == 0x1a2 {
                    print!(
                        " {}{}",
                        hex(&out.body.tag.to_le_bytes()),
                        hex(&out.body.data)
                    );
                }
            }
            "0x2c26590" => {
                let rec = abi::Operation {
                    tag: u16::from_le_bytes(decode(&record[..4])),
                    data: decode(&record[4..]),
                };
                let mut result = abi::Executed {
                    tag: [0xa5; 16],
                    body: abi::Operation {
                        tag: 0,
                        data: [0; 110],
                    },
                };
                let out = abi::operate(&mut result, &mut small, &who, rec);
                let tag = u128::from_le_bytes(out.tag);
                if tag == 0 {
                    print!(
                        "0 {}{}",
                        hex(&out.body.tag.to_le_bytes()),
                        hex(&out.body.data)
                    );
                } else {
                    print!("{tag} {}", out.body.tag);
                }
            }
            _ => panic!("unknown conversion"),
        }
        state(&small);
    }
}
