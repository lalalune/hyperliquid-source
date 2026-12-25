//! Finite-state entropy tables shared by literal weights and sequences.
use super::{InvalidZstd, Result, Reverse, take};

// Normalized frequencies are packed forward, least-significant bit first.
struct Counts<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Counts<'_> {
    fn read(&mut self, width: usize) -> Result<usize> {
        if self.pos + width > self.data.len().saturating_mul(8) {
            return Err(InvalidZstd);
        }
        let at = self.pos / 8;
        let word = usize::from(self.data[at])
            | (usize::from(self.data.get(at + 1).copied().unwrap_or(0)) << 8)
            | (usize::from(self.data.get(at + 2).copied().unwrap_or(0)) << 16);
        let shift = self.pos % 8;
        self.pos += width;
        // Legacy codebooks can cross the second byte.
        Ok((word >> shift) & ((1 << width) - 1))
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Entry {
    pub(super) symbol: u8,
    pub(super) bits: u8,
    base: u16,
}

impl Entry {
    pub(super) fn next(self, stream: &mut Reverse<'_>) -> Result<usize> {
        Ok(usize::from(self.base) + stream.read(self.bits)?)
    }
}

pub(super) struct Table<const ROWS: usize = 512> {
    bits: u8,
    rows: [Entry; ROWS],
}

impl<const ROWS: usize> Table<ROWS> {
    pub(super) fn single(symbol: u8) -> Self {
        let mut rows = [Entry::default(); ROWS];
        rows[0].symbol = symbol;
        Self { bits: 0, rows }
    }

    // Before v06, raw FSE modes read fixed-width symbols directly.
    pub(super) fn fixed(bits: u8) -> Result<Self> {
        let mut table = Self::single(0);
        table.bits = bits;
        let entries = table.rows.get_mut(..1usize << bits).ok_or(InvalidZstd)?;
        for (symbol, row) in entries.iter_mut().enumerate() {
            row.symbol = symbol as u8;
            row.bits = bits;
        }
        Ok(table)
    }

    pub(super) fn start(&self, stream: &mut Reverse<'_>) -> Result<usize> {
        stream.read(self.bits)
    }

    pub(super) fn entry(&self, state: usize) -> Entry {
        // The initial state has table-log bits. Every later state is in a
        // subrange of that same interval by construction below.
        self.rows[state]
    }

    pub(super) fn read(input: &mut &[u8], symbols: usize, max_log: u8) -> Result<Self> {
        let mut reader = Counts {
            data: input,
            pos: 0,
        };
        let log = reader.read(4)? as u8 + 5;
        if log > max_log || symbols > 256 {
            return Err(InvalidZstd);
        }
        let mut freq = [0i16; 256];
        let mut index = 0;
        let mut remaining = 1usize << log;
        while remaining != 0 {
            // There are remaining+2 possibilities: -1, 0 and 1..remaining.
            // Small codes omit the high bit.
            let width = (remaining + 1).ilog2() as usize;
            let half = 1 << width;
            let short = 2 * half - remaining - 2;
            let low = reader.read(width)?;
            let encoded = if low >= short && reader.read(1)? != 0 {
                low + half - short
            } else {
                low
            };
            let count = encoded as i16 - 1;
            if index >= symbols {
                return Err(InvalidZstd);
            }
            remaining = remaining
                .checked_sub(usize::from(count.unsigned_abs()))
                .ok_or(InvalidZstd)?;
            freq[index] = count;
            index += 1;
            if count == 0 {
                loop {
                    let skip = reader.read(2)?;
                    index += skip;
                    if index >= symbols {
                        return Err(InvalidZstd);
                    }
                    if skip != 3 {
                        break;
                    }
                }
            }
        }
        let consumed = reader.pos.div_ceil(8);
        take(input, consumed)?;
        Self::spread(&freq[..index], log)
    }

    pub(super) fn spread(freq: &[i16], bits: u8) -> Result<Self> {
        let size = 1usize << bits;
        if size > ROWS || freq.len() > 256 {
            return Err(InvalidZstd);
        }
        let mut rows = [Entry::default(); ROWS];
        let mut ranks = [0usize; 256];
        let mut high = size;
        let mut total = 0;
        // Each -1 reserves one row from the end. The odd step then
        // permutes the remaining rows, skipping those reservations.
        for (symbol, &weight) in freq.iter().enumerate() {
            ranks[symbol] = usize::from(weight.unsigned_abs());
            total += ranks[symbol];
            if weight == -1 {
                high = high.checked_sub(1).ok_or(InvalidZstd)?;
                rows[high].symbol = symbol as u8;
            }
        }
        if total != size {
            return Err(InvalidZstd);
        }
        let step = size / 2 + size / 8 + 3;
        let mut position = 0;
        for (symbol, &weight) in freq.iter().enumerate() {
            for _ in 0..weight {
                rows[position].symbol = symbol as u8;
                loop {
                    position = (position + step) & (size - 1);
                    if position < high {
                        break;
                    }
                }
            }
        }
        for row in &mut rows[..size] {
            let rank = &mut ranks[usize::from(row.symbol)];
            row.bits = bits - rank.ilog2() as u8;
            row.base = ((*rank << row.bits) - size) as u16;
            *rank += 1;
        }
        Ok(Self { bits, rows })
    }
}

// A compressed Huffman header interleaves two states. If a full next
// state cannot be read, each state's last symbol is already determined.
pub(super) fn weights(mut data: &[u8], out: &mut [u8; 256]) -> Result<usize> {
    let table = Table::<512>::read(&mut data, 256, 6)?;
    let mut stream = Reverse::new(data)?;
    let mut a = table.start(&mut stream)?;
    let mut b = table.start(&mut stream)?;
    let mut n = 0;
    while n < 254 {
        let entry = table.entry(a);
        out[n] = entry.symbol;
        n += 1;
        if stream.left < usize::from(entry.bits) {
            out[n] = table.entry(b).symbol;
            return Ok(n + 1);
        }
        (a, b) = (b, entry.next(&mut stream)?);
    }
    Err(InvalidZstd)
}
