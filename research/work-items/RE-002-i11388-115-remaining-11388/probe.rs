// SPDX-License-Identifier: MIT
#![no_std]
#![forbid(unsafe_code)]

// Project only the observed one-byte fast paths. No heap or target execution.
struct Reader {
    cursor: usize,
    charge: usize,
    limit: usize,
}

impl Reader {
    const fn claim(&mut self, n: usize) -> bool {
        self.charge += n;
        self.charge <= self.limit
    }

    const fn prefix(&mut self, wire: &[u8], width: usize) -> Option<usize> {
        if !self.claim(width) {
            return None;
        }
        assert!(wire.len() - self.cursor > width && wire[self.cursor] < 251);
        self.cursor += 1;
        Some(wire[self.cursor - 1] as usize)
    }

    const fn batch(&mut self, wire: &[u8]) -> u8 {
        let Some(tag) = self.prefix(wire, 4) else { return 2 };
        assert!(tag == 0);
        let Some(rows) = self.prefix(wire, 8) else { return 2 };
        if !self.claim(32 * rows) {
            return 2;
        }
        let mut row = 0;
        while row < rows {
            self.charge -= 32;
            let mut field = 0;
            while field < 2 {
                let Some(n) = self.prefix(wire, 8) else { return 2 };
                if !self.claim(n) {
                    return 2;
                }
                if wire.len() - self.cursor < n {
                    return if cfg!(without_guard) { 0 } else { 1 };
                }
                self.cursor += n;
                field += 1;
            }
            row += 1;
        }
        18 // inner vector success tag
    }
}

// Both keys have length one. Only the last field can be short.
const fn sample(first: usize, second: usize, short: bool, limit: usize) -> [u8; 3] {
    let mut wire = [0u8; 42];
    wire[1] = 2;
    wire[2] = 1;
    wire[4] = first as u8;
    wire[5 + first] = 1;
    wire[7 + first] = second as u8;
    let (input, _) = wire.split_at(wire.len() - short as usize);
    let mut reader = Reader { cursor: 0, charge: 0, limit };
    let result = reader.batch(input);
    [result, reader.cursor as u8, reader.charge as u8]
}

const fn cases() -> [[[u8; 3]; 4]; 86] {
    let mut out = [[[0; 3]; 4]; 86];
    let mut i = 0;
    while i < out.len() {
        out[i] = [
            sample(23, 11, false, i), sample(23, 11, true, i),
            sample(11, 23, false, i), sample(11, 23, true, i),
        ];
        i += 1;
    }
    out
}

#[used]
pub static RESULTS: [[[u8; 3]; 4]; 86] = cases();
