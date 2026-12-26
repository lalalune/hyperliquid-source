//! Node #115, 0x2a9ae10. Abstract drop effects for the suspended CLI future.
//! Addresses here are labels. Never dereference captured pointers or call the node.
use std::io::{self, Read, Write};

const EMPTY: u64 = 1 << 63;
const CHILD: u64 = 0x2ac25f0;
const OTHER: u64 = 0x2ac24f0;
const OWNED: u64 = 0x2a9ff60;
const TIMER: u64 = 0x2abc7e0;

#[derive(PartialEq)]
enum Exit {
    Return,
    Resume,
    DoublePanic,
}

struct Cleanup<'a> {
    frame: &'a mut [u8],
    count: u64,
    faults: u8,
    exit: Exit,
    calls: Vec<[u64; 4]>,
}

impl Cleanup<'_> {
    fn word(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.frame[at..at + 8].try_into().unwrap())
    }

    // A failed drop continues cleanup. A second failure terminates immediately.
    fn drop_at(&mut self, target: u64, arg: u64) -> Result<(), ()> {
        self.calls.push([target, arg, 0, 0]);
        let failed = self.faults & 1 != 0;
        self.faults >>= 1;
        if failed {
            if self.exit == Exit::Resume {
                self.exit = Exit::DoublePanic;
                return Err(());
            }
            self.exit = Exit::Resume;
        }
        Ok(())
    }

    fn release(&mut self, at: usize) {
        let capacity = self.word(at);
        if capacity != 0 {
            self.calls.push([0x635de30, self.word(at + 8), capacity, 0]);
        }
    }

    fn optional(&mut self, flag: usize, at: usize) {
        if self.frame[flag] != 0 && self.word(at) != EMPTY {
            self.release(at);
        }
        self.frame[flag] = 0;
    }

    fn reset(&mut self, at: usize) {
        self.frame[at..at + 32].fill(0);
        self.frame[at] = 1;
    }

    fn run(&mut self) -> Result<(), ()> {
        match self.frame[0x21a] {
            tag @ (3 | 4) => {
                self.drop_at(0x2abde10, 0x220)?;
                self.frame[if tag == 3 { 0x209 } else { 0x208 }] = 0;
            }
            5 => {
                self.drop_at(CHILD, 0x2d0)?;
                self.reset(0x238);
                self.release(0x220);
            }
            6..=8 => {
                self.drop_at(CHILD, 0x2b8)?;
                self.reset(0x220);
            }
            9 => {
                if self.frame[0x2c8] == 3 && self.frame[0x2c0] == 3 {
                    self.count = self.count.wrapping_sub(1);
                    if self.count == 0 {
                        let drop_last = if self.frame[0x250] == 0 {
                            0x5ce86d0
                        } else {
                            0x5ce8da0
                        };
                        self.drop_at(drop_last, 0x258)?;
                    }
                    self.drop_at(TIMER, 0x260)?;
                }
                self.release(0x220);
            }
            10 => {
                self.drop_at(OTHER, 0x240)?;
                self.drop_at(OWNED, self.word(0x238))?;
                self.release(0x220);
            }
            tag @ (11 | 12) => {
                if tag == 11 {
                    self.drop_at(OTHER, 0x278)?;
                    self.release(0x260);
                    self.drop_at(OWNED, self.word(0x258))?;
                } else {
                    self.drop_at(CHILD, 0x220)?;
                }
                self.reset(0x150);
                self.optional(0x206, 0x240);
                self.optional(0x207, 0x228);
                self.release(0x138);
            }
            13 => {
                self.drop_at(CHILD, 0x400)?;
                for at in [0x348, 0x2d0, 0x238] {
                    self.reset(at);
                }
            }
            _ => return Ok(()),
        }
        self.frame[0x20a..0x218].fill(0);
        self.optional(0x205, 0xa8);
        self.frame[0x218..0x21a].fill(0);
        Ok(())
    }
}

// Binary fixture driver. The frame is a prefix, large enough for the observed
// accesses and the last child address. Its length is not an inferred type size.
fn main() -> io::Result<()> {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    assert_eq!(input.len() % 0x409, 0);
    for row in input.chunks_exact_mut(0x409) {
        let mut state = Cleanup {
            faults: row[0],
            count: u64::from_le_bytes(row[1..9].try_into().unwrap()),
            frame: &mut row[9..],
            calls: vec![],
            exit: Exit::Return,
        };
        let result = state.run();
        assert_eq!(result.is_err(), state.exit == Exit::DoublePanic);
        out.write_all(&[state.exit as u8, state.calls.len() as u8])?;
        for args in state.calls {
            for word in args {
                out.write_all(&word.to_le_bytes())?;
            }
        }
        out.write_all(&state.count.to_le_bytes())?;
        out.write_all(state.frame)?;
    }
    out.flush()
}
