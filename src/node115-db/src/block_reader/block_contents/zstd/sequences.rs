//! Zstandard sequence codes, repeat distances and overlap-safe matches.
use super::{InvalidZstd, Result, Reverse, byte, fse::Table, number, room, take};

// RFC 8878, section 3.1.1.3.2.2. Generate the three predefined
// distributions from the protocol ranges rather than storing decode tables.
#[derive(Clone, Copy)]
pub(super) enum Alphabet {
    Literal,
    Offset,
    Match,
}

impl Alphabet {
    pub(super) fn predefined<const ROWS: usize>(self) -> Result<Table<ROWS>> {
        let (size, log) = match self {
            Self::Literal => (36, 6),
            Self::Offset => (29, 5),
            Self::Match => (53, 6),
        };
        let mut counts = [0i16; 53];
        for (index, count) in counts[..size].iter_mut().enumerate() {
            *count = match (self, index) {
                (Self::Literal, 0) | (Self::Match, 1) => 4,
                (Self::Literal, 1 | 25) | (Self::Match, 2) => 3,
                (Self::Literal, 2..=12 | 16..=24 | 26)
                | (Self::Offset, 6..=8)
                | (Self::Match, 3..=8) => 2,
                (Self::Literal, 32..) | (Self::Offset, 24..) | (Self::Match, 46..) => -1,
                _ => 1,
            };
        }
        Table::spread(&counts[..size], log)
    }

    fn select<'a>(
        self,
        slot: &'a mut Option<Table>,
        mode: u8,
        input: &mut &[u8],
    ) -> Result<&'a Table> {
        let (size, log) = match self {
            Self::Literal => (36, 9),
            Self::Offset => (32, 8),
            Self::Match => (53, 9),
        };
        let selected = match mode {
            0 => self.predefined()?,
            1 => {
                let symbol = byte(input)?;
                if usize::from(symbol) >= size {
                    return Err(InvalidZstd);
                }
                Table::single(symbol)
            }
            2 => Table::read(input, size, log)?,
            _ => return slot.as_ref().ok_or(InvalidZstd),
        };
        Ok(slot.insert(selected))
    }
}

// Literal lengths start at zero, match lengths at three. For each code,
// preceding ranges contribute exactly two to the power of their bit width.
const fn lengths<const N: usize>(base: usize, singles: usize) -> [(usize, u8); N] {
    let mut values = [(0, 0); N];
    let mut i = 0;
    let mut next = base;
    while i < N {
        let bits = if i < singles {
            0
        } else {
            match i - singles {
                0..=3 => 1,
                4..=5 => 2,
                6..=7 => 3,
                8 => 4,
                9 if base == 3 => 4,
                10 if base == 3 => 5,
                k if base == 3 => k as u8 - 4,
                k => k as u8 - 3,
            }
        };
        values[i] = (next, bits);
        next += 1usize << bits;
        i += 1;
    }
    values
}

pub(super) const LL: [(usize, u8); 36] = lengths(0, 16);
pub(super) const ML: [(usize, u8); 53] = lengths(3, 32);

pub(super) struct History<'a> {
    dictionary: &'a [u8],
    distances: [usize; 3],
    literal: Option<Table>,
    offset: Option<Table>,
    matched: Option<Table>,
}

fn distance(recent: &mut [usize; 3], code: usize, empty: bool) -> Result<usize> {
    // A zero-length literal run shifts the three repeat meanings by one.
    let value = if code > 3 {
        code - 3
    } else {
        match code + usize::from(empty) {
            1 => return Ok(recent[0]),
            2 => {
                recent.swap(0, 1);
                return Ok(recent[0]);
            }
            3 => recent[2],
            _ => recent[0]
                .checked_sub(1)
                .filter(|&n| n > 0)
                .ok_or(InvalidZstd)?,
        }
    };
    *recent = [value, recent[0], recent[1]];
    Ok(value)
}

// A match can start in the dictionary, cross into this frame, and
// then overlap the bytes just written. Never read a previous frame.
pub(super) fn copy_match(
    dictionary: &[u8],
    output: &mut Vec<u8>,
    frame_start: usize,
    back: usize,
    end: usize,
) -> Result<()> {
    if back == 0 {
        return Err(InvalidZstd);
    }
    let written = output.len() - frame_start;
    if back > written {
        let before = back - written;
        let index = dictionary.len().checked_sub(before).ok_or(InvalidZstd)?;
        let count = before.min(end - output.len());
        output.extend_from_slice(&dictionary[index..index + count]);
        if output.len() == end {
            return Ok(());
        }
    }
    let from = output.len() - back;
    while output.len() < end {
        let n = (output.len() - from).min(end - output.len());
        output.extend_from_within(from..from + n);
    }
    Ok(())
}

impl<'a> History<'a> {
    // The dictionary stores offset codes, match lengths and literal lengths
    // in that order, followed by three little-endian distances. Only the
    // content after those distances is available to a backward match.
    pub(super) fn trained(mut input: &'a [u8]) -> Result<Self> {
        let mut state = Self::with_dictionary(&[]);
        Alphabet::Offset.select(&mut state.offset, 2, &mut input)?;
        Alphabet::Match.select(&mut state.matched, 2, &mut input)?;
        Alphabet::Literal.select(&mut state.literal, 2, &mut input)?;
        for value in &mut state.distances {
            *value = number(&mut input, 4)?;
        }
        if state.distances.iter().any(|&n| n == 0 || n > input.len()) {
            return Err(InvalidZstd);
        }
        state.dictionary = input;
        Ok(state)
    }

    pub(super) fn with_dictionary(dictionary: &'a [u8]) -> Self {
        Self {
            dictionary,
            distances: [1, 4, 8],
            literal: None,
            offset: None,
            matched: None,
        }
    }

    pub(super) fn expand(
        &mut self,
        mut input: &[u8],
        mut literals: &[u8],
        output: &mut Vec<u8>,
        frame_start: usize,
        bound: usize,
    ) -> Result<()> {
        let count = match byte(&mut input)? {
            0xff => 0x7f00 + number(&mut input, 2)?,
            n @ 0x80..=0xfe => ((usize::from(n) - 128) << 8) + number(&mut input, 1)?,
            n => usize::from(n),
        };
        if count == 0 {
            if !input.is_empty() {
                return Err(InvalidZstd);
            }
        } else {
            let flags = byte(&mut input)?;
            if flags & 3 != 0 || literals.len() + 3 * count > bound - output.len() {
                return Err(InvalidZstd);
            }
            let ll = Alphabet::Literal.select(&mut self.literal, flags >> 6, &mut input)?;
            let of = Alphabet::Offset.select(&mut self.offset, (flags >> 4) & 3, &mut input)?;
            let ml = Alphabet::Match.select(&mut self.matched, (flags >> 2) & 3, &mut input)?;
            let mut bits = Reverse::new(input)?;
            let mut literal_state = ll.start(&mut bits)?;
            let mut offset_state = of.start(&mut bits)?;
            let mut match_state = ml.start(&mut bits)?;
            for i in 0..count {
                let a = ll.entry(literal_state);
                let b = of.entry(offset_state);
                let c = ml.entry(match_state);
                let (lit_base, lit_bits) = LL[usize::from(a.symbol)];
                let (match_base, match_bits) = ML[usize::from(c.symbol)];
                let code = (1usize << b.symbol) + bits.read(b.symbol)?;
                let length = match_base + bits.read(match_bits)?;
                let run = lit_base + bits.read(lit_bits)?;
                let back = distance(&mut self.distances, code, run == 0)?;
                let fresh = take(&mut literals, run)?;
                let end = room(output, run + length, bound)?;
                output.extend_from_slice(fresh);
                copy_match(self.dictionary, output, frame_start, back, end)?;
                if i + 1 < count {
                    literal_state = a.next(&mut bits)?;
                    match_state = c.next(&mut bits)?;
                    offset_state = b.next(&mut bits)?;
                }
            }
            bits.finish()?;
        }
        room(output, literals.len(), bound)?;
        output.extend_from_slice(literals);
        Ok(())
    }
}

#[test]
fn repeat_codes_depend_on_the_literal_run() {
    let mut d = [1, 4, 8];
    assert_eq!(distance(&mut d, 3, true), Err(InvalidZstd));
    assert_eq!(distance(&mut d, 1, true), Ok(4));
    assert_eq!(d, [4, 1, 8]);
    assert_eq!(distance(&mut d, 3, true), Ok(3));
    assert_eq!(d, [3, 4, 1]);
    assert_eq!(distance(&mut d, 3, false), Ok(1));
    assert_eq!(d, [1, 3, 4]);
    assert_eq!(distance(&mut d, 8, true), Ok(5));
    assert_eq!(d, [5, 1, 3]);
}
