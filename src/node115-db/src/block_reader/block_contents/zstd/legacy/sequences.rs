//! Sequence entropy, old length extensions and versioned repeat offsets.
use super::super::{
    Reverse,
    fse::Table,
    sequences::{Alphabet, LL, ML, copy_match},
};
use super::{InvalidZstd, Result, byte, number, room, take};

type Codes = Table<1024>;

pub(super) struct History {
    version: u8,
    literal: Codes,
    offset: Codes,
    matched: Codes,
    can_repeat: bool,
    recent: [usize; 3],
}

fn select(
    table: &mut Codes,
    alphabet: Alphabet,
    mode: u8,
    input: &mut &[u8],
    version: u8,
    repeat: bool,
) -> Result<()> {
    use Alphabet::*;
    let (size, log, width) = match (version <= 5, alphabet) {
        (true, Literal) => (64, 10, 6),
        (true, Offset) => (32, 9, 5),
        (true, Match) => (128, 10, 7),
        (false, Literal) => (36, 9, 0),
        (false, Offset) => (29, 8, 0),
        (false, Match) => (53, 9, 0),
    };
    // v01–v04 use 1 for plain symbols, 2 for a single symbol and
    // otherwise carry normalized frequencies. v05 changes the tags.
    let mode = if version <= 4 {
        [3, 0, 1, 3][usize::from(mode)]
    } else {
        mode
    };
    *table = match mode {
        0 if version <= 5 => Codes::fixed(width)?,
        0 => alphabet.predefined()?,
        1 => {
            let symbol = byte(input)?;
            if usize::from(symbol) >= size {
                return Err(InvalidZstd);
            }
            Codes::single(symbol)
        }
        2 if repeat => return Ok(()),
        3 if input.len() >= 4 => Codes::read(input, size, log)?,
        _ => return Err(InvalidZstd),
    };
    Ok(())
}

fn sequence_count(version: u8, input: &mut &[u8]) -> Result<usize> {
    if version <= 4 {
        return number(input, 2);
    }
    match byte(input)? {
        255 if version >= 6 => Ok(0x7f00 + number(input, 2)?),
        hi @ 128.. => Ok((usize::from(hi - 128) << 8) + number(input, 1)?),
        n => Ok(usize::from(n)),
    }
}

// v01–v05 keep a separate forward byte stream of exceptional lengths.
fn extended(version: u8, code: u8, max: u8, extra: &mut &[u8]) -> Result<usize> {
    if code != max {
        return Ok(usize::from(code));
    }
    let add = byte(extra)?;
    if add < 255 {
        return Ok(usize::from(max) + usize::from(add));
    }
    if version < 5 {
        return number(extra, 3);
    }
    let mut n = number(extra, 2)?;
    if n & 1 != 0 {
        n += number(extra, 1)? << 16;
    }
    Ok(n >> 1)
}

fn initial(version: u8) -> [usize; 3] {
    match version {
        1 | 2 => [0, 1, 0],
        3 | 4 => [4, 4, 0],
        5 | 6 => [1, 1, 1],
        _ => [1, 4, 8],
    }
}

fn old_distance(
    version: u8,
    recent: &mut [usize; 3],
    code: u8,
    empty: bool,
    bits: &mut Reverse<'_>,
) -> Result<usize> {
    let distance = if code == 0 {
        recent[usize::from(empty)]
    } else {
        let width = code - 1;
        let base = if version >= 2 && code > 26 {
            1
        } else {
            1usize << width
        };
        base + bits.read(width)?
    };
    if version <= 3 || code != 0 || empty {
        recent[1] = recent[0];
    }
    recent[0] = distance;
    Ok(distance)
}

// v06–v07 swap the two most recent codes when no literals precede
// the match. The third code keeps its meaning in both cases.
fn new_distance(
    version: u8,
    recent: &mut [usize; 3],
    code: u8,
    empty: bool,
    bits: &mut Reverse<'_>,
) -> Result<usize> {
    let tail = bits.read(code)?;
    let value = if version == 6 && code > 26 {
        1 + tail
    } else {
        (1usize << code) - 1 + tail
    };
    if value < 3 {
        let index = if empty && value < 2 { 1 - value } else { value };
        recent[..=index].rotate_right(1);
    } else {
        *recent = [value - 2, recent[0], recent[1]];
    }
    Ok(recent[0])
}

impl History {
    pub(super) fn new(version: u8) -> Self {
        Self {
            version,
            literal: Codes::single(0),
            offset: Codes::single(0),
            matched: Codes::single(0),
            recent: initial(version),
            can_repeat: false,
        }
    }

    pub(super) fn load_dictionary(&mut self, input: &mut &[u8], size: usize) -> Result<()> {
        select(
            &mut self.offset,
            Alphabet::Offset,
            3,
            input,
            self.version,
            false,
        )?;
        select(
            &mut self.matched,
            Alphabet::Match,
            3,
            input,
            self.version,
            false,
        )?;
        select(
            &mut self.literal,
            Alphabet::Literal,
            3,
            input,
            self.version,
            false,
        )?;
        if self.version == 7 {
            let mut distances = take(input, 12)?;
            for back in &mut self.recent {
                *back = number(&mut distances, 4)?;
                if *back == 0 || *back >= size {
                    return Err(InvalidZstd);
                }
            }
        }
        self.can_repeat = true;
        Ok(())
    }

    pub(super) fn expand(
        &mut self,
        mut input: &[u8],
        mut literals: &[u8],
        dictionary: &[u8],
        output: &mut Vec<u8>,
        start: usize,
        capacity: usize,
    ) -> Result<()> {
        let v = self.version;
        let count = sequence_count(v, &mut input)?;
        if literals.len() + count * (if v <= 5 { 4 } else { 3 }) > capacity - output.len() {
            return Err(InvalidZstd);
        }
        if v >= 5 && count == 0 {
            if v == 6 {
                self.can_repeat = false;
            }
        } else {
            let flags = byte(&mut input)?;
            let mut extra = if v <= 5 {
                let high = if flags & 2 == 0 {
                    flags & 1
                } else {
                    byte(&mut input)?
                };
                let size = (usize::from(high) << 8) + number(&mut input, 1)?;
                take(&mut input, size)?
            } else {
                &[][..]
            };
            if input.len() < 3 {
                return Err(InvalidZstd);
            }
            select(
                &mut self.literal,
                Alphabet::Literal,
                flags >> 6,
                &mut input,
                v,
                self.can_repeat,
            )?;
            select(
                &mut self.offset,
                Alphabet::Offset,
                (flags >> 4) & 3,
                &mut input,
                v,
                self.can_repeat,
            )?;
            select(
                &mut self.matched,
                Alphabet::Match,
                (flags >> 2) & 3,
                &mut input,
                v,
                self.can_repeat,
            )?;
            // v05 can reuse tables only after a formatted dictionary.
            // v06 consumes that permission once, v07 saves each new table.
            if v >= 6 {
                self.can_repeat = v == 7;
            }
            if v != 7 {
                self.recent = initial(v);
            }
            let mut bits = Reverse::new(input)?;
            let mut ll = self.literal.start(&mut bits)?;
            let mut of = self.offset.start(&mut bits)?;
            let mut ml = self.matched.start(&mut bits)?;
            for index in 0..count {
                let a = self.literal.entry(ll);
                let b = self.offset.entry(of);
                let c = self.matched.entry(ml);
                // All versions initialize LL/OF/ML in that order, but the
                // update order and position of the low distance bits differ.
                let (run, back, length) = if v <= 5 {
                    let run = extended(v, a.symbol, 63, &mut extra)?;
                    if v <= 4 {
                        ll = a.next(&mut bits)?;
                        of = b.next(&mut bits)?;
                    }
                    let back =
                        old_distance(v, &mut self.recent, b.symbol, a.symbol == 0, &mut bits)?;
                    if v == 5 && index + 1 < count {
                        of = b.next(&mut bits)?;
                        ll = a.next(&mut bits)?;
                    }
                    if v <= 4 || index + 1 < count {
                        ml = c.next(&mut bits)?;
                    }
                    let length = extended(v, c.symbol, 127, &mut extra)? + 4;
                    (run, back, length)
                } else {
                    let back =
                        new_distance(v, &mut self.recent, b.symbol, a.symbol == 0, &mut bits)?;
                    let (base, width) = ML[usize::from(c.symbol)];
                    let length = base + bits.read(width)?;
                    let (base, width) = LL[usize::from(a.symbol)];
                    let run = base + bits.read(width)?;
                    if index + 1 < count {
                        ll = a.next(&mut bits)?;
                        ml = c.next(&mut bits)?;
                        of = b.next(&mut bits)?;
                    }
                    (run, back, length)
                };
                let text = take(&mut literals, run)?;
                // Native sequences require eight bytes of remaining
                // destination after the literal run, even for short matches.
                if run + 8 > capacity - output.len() {
                    return Err(InvalidZstd);
                }
                let end = room(output, run + length, capacity)?;
                output.extend_from_slice(text);
                copy_match(dictionary, output, start, back, end)?;
            }
            if v <= 4 {
                bits.finish()?;
            }
        }
        room(output, literals.len(), capacity)?;
        output.extend_from_slice(literals);
        Ok(())
    }
}
