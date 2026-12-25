//! Older literal headers, Huffman weights and one- or four-stream output.
use super::super::{Reverse, fse::Table, literals::Tree};
use super::{BLOCK, InvalidZstd, Result, byte, number, room, take};

type Codebook = Tree<4096>;

#[derive(Default)]
pub(super) struct Literals {
    prior: Option<Codebook>,
    bytes: Vec<u8>,
}

// Through v05, both interleaved states must finish at zero. Starting
// in v06 the last two symbols are determined without a final transition.
fn entropy_weights(version: u8, mut data: &[u8], weights: &mut [u8; 256]) -> Result<usize> {
    if data.len() < 4 {
        return Err(InvalidZstd);
    }
    let table = Table::<4096>::read(&mut data, 256, 12)?;
    let mut bits = Reverse::new(data)?;
    let mut a = table.start(&mut bits)?;
    let mut b = table.start(&mut bits)?;
    for n in 0..255 {
        if version <= 5 && bits.left == 0 && a == 0 {
            return if b == 0 { Ok(n) } else { Err(InvalidZstd) };
        }
        let step = table.entry(a);
        weights[n] = step.symbol;
        if version >= 6 && bits.left < usize::from(step.bits) {
            if n == 254 {
                return Err(InvalidZstd);
            }
            weights[n + 1] = table.entry(b).symbol;
            return Ok(n + 2);
        }
        (a, b) = (b, step.next(&mut bits)?);
    }
    if version <= 5 && bits.left == 0 && a == 0 && b == 0 {
        Ok(255)
    } else {
        Err(InvalidZstd)
    }
}

fn codebook(input: &mut &[u8], version: u8) -> Result<Codebook> {
    let flag = byte(input)?;
    let mut weights = [0; 256];
    let count = match flag {
        0..=127 => entropy_weights(version, take(input, usize::from(flag))?, &mut weights)?,
        128..=241 => {
            let n = usize::from(flag) - 127;
            let pairs = take(input, n.div_ceil(2))?;
            for (i, w) in weights[..n].iter_mut().enumerate() {
                *w = if i & 1 == 0 {
                    pairs[i / 2] >> 4
                } else {
                    pairs[i / 2] & 15
                };
            }
            n
        }
        _ => {
            let code = usize::from(flag - 242);
            let n = (2usize << (code / 2)) - 1 + (code & 1);
            weights[..n].fill(1);
            n
        }
    };
    Codebook::from_weights(weights, count)
}

fn four(
    tree: &Codebook,
    mut data: &[u8],
    count: usize,
    out: &mut Vec<u8>,
    interleave: bool,
) -> Result<()> {
    let mut jumps = take(&mut data, 6)?;
    let mut streams = [&[][..]; 4];
    for slot in &mut streams[..3] {
        *slot = take(&mut data, number(&mut jumps, 2)?)?;
    }
    streams[3] = data;
    if interleave {
        // v01 emits groups of 16, rotating four lanes. Any tail belongs
        // entirely to the first lane, unlike later contiguous quarters.
        let mut lanes = [
            Reverse::new(streams[0])?,
            Reverse::new(streams[1])?,
            Reverse::new(streams[2])?,
            Reverse::new(streams[3])?,
        ];
        while lanes[1].left != 0 {
            if out.len() + 16 > count {
                return Err(InvalidZstd);
            }
            for _ in 0..4 {
                for bits in &mut lanes {
                    out.push(tree.symbol(bits)?);
                }
            }
        }
        while out.len() < count {
            out.push(tree.symbol(&mut lanes[0])?);
        }
        for lane in lanes {
            lane.finish()?;
        }
    } else {
        let part = count.div_ceil(4);
        let last = count.checked_sub(3 * part).ok_or(InvalidZstd)?;
        for (i, stream) in streams.into_iter().enumerate() {
            tree.expand(stream, if i == 3 { last } else { part }, out)?;
        }
    }
    Ok(())
}

// The v07 repeat reader requires an X4 table. These are the first
// output lengths in 256-byte units selecting X4 for each ratio bucket,
// derived from the integer comparisons at 0x62e24fa. 513 is unreachable.
fn reusable(encoded: usize, plain: usize) -> bool {
    const FIRST: [usize; 16] = [
        513, 513, 31, 25, 22, 20, 17, 19, 21, 25, 34, 50, 64, 186, 513, 513,
    ];
    plain / 256 >= FIRST[encoded * 16 / plain]
}

enum Kind {
    Plain,
    Run,
    Huffman {
        single: bool,
        reuse: bool,
        size: usize,
    },
}

fn header(input: &mut &[u8], version: u8) -> Result<(Kind, usize)> {
    let first = *input.first().ok_or(InvalidZstd)?;
    match version {
        1 => {
            let word = big(input, 3)?;
            let size = word & 0x7ffff;
            match first >> 6 {
                0 => {
                    let n = big(input, 2)? + (usize::from((first >> 3) & 7) << 16);
                    Ok((
                        Kind::Huffman {
                            single: false,
                            reuse: false,
                            size: size.checked_sub(2).ok_or(InvalidZstd)?,
                        },
                        n,
                    ))
                }
                1 => Ok((Kind::Plain, size)),
                2 => Ok((Kind::Run, size)),
                _ => Err(InvalidZstd),
            }
        }
        2..=4 => match first & 3 {
            0 => {
                let word = number(input, 5)?;
                Ok((
                    Kind::Huffman {
                        single: false,
                        reuse: false,
                        size: word >> 21,
                    },
                    (word >> 2) & 0x7ffff,
                ))
            }
            1 => Ok((Kind::Plain, number(input, 3)? >> 2)),
            2 => Ok((Kind::Run, number(input, 3)? >> 2)),
            _ => Err(InvalidZstd),
        },
        _ => {
            let format = usize::from((first >> 4) & 3);
            let tag = first >> 6;
            if tag >= 2 {
                let n = match format {
                    0 | 1 => usize::from(byte(input)? & 31),
                    2 => big(input, 2)? & 0xfff,
                    _ => big(input, 3)? & 0xfffff,
                };
                return Ok((if tag == 2 { Kind::Plain } else { Kind::Run }, n));
            }
            if (tag == 1 && format != 1) || (tag == 0 && input.len() < 5) {
                return Err(InvalidZstd);
            }
            let width = [10, 10, 14, 18][format];
            let word = big(input, (4 + 2 * width) / 8)?;
            let mask = (1usize << width) - 1;
            Ok((
                Kind::Huffman {
                    single: format == 1,
                    reuse: tag == 1,
                    size: word & mask,
                },
                (word >> width) & mask,
            ))
        }
    }
}

fn big(input: &mut &[u8], n: usize) -> Result<usize> {
    Ok(take(input, n)?
        .iter()
        .fold(0, |word, &x| (word << 8) | usize::from(x)))
}

impl Literals {
    pub(super) fn load_dictionary(&mut self, input: &mut &[u8], version: u8) -> Result<()> {
        self.prior = Some(codebook(input, version)?);
        Ok(())
    }

    pub(super) fn decode(&mut self, input: &mut &[u8], version: u8, limit: usize) -> Result<&[u8]> {
        if match version {
            1 => false,
            2 | 3 => input.len() < 11,
            4 => !(11..=BLOCK).contains(&input.len()),
            _ => !(3..BLOCK).contains(&input.len()),
        } {
            return Err(InvalidZstd);
        }
        let (kind, count) = header(input, version)?;
        self.bytes.clear();
        room(
            &mut self.bytes,
            count,
            if version == 1 {
                limit
            } else {
                limit.min(BLOCK)
            },
        )?;
        match kind {
            Kind::Plain => self.bytes.extend_from_slice(take(input, count)?),
            Kind::Run => self.bytes.resize(count, byte(input)?),
            Kind::Huffman {
                single,
                reuse,
                size,
            } => {
                let data = take(input, size)?;
                self.huffman(data, count, version, single, reuse)?;
            }
        }
        if version == 6 {
            self.prior = None;
        }
        Ok(&self.bytes)
    }

    fn huffman(
        &mut self,
        mut data: &[u8],
        count: usize,
        version: u8,
        single: bool,
        reuse: bool,
    ) -> Result<()> {
        if reuse {
            let previous = self.prior.as_ref().ok_or(InvalidZstd)?;
            return previous.expand(data, count, &mut self.bytes);
        }
        if !single && version != 1 {
            if count == 0 || data.len() > count || (data.len() == count && matches!(version, 5 | 7))
            {
                return Err(InvalidZstd);
            }
            if data.len() == count {
                self.bytes.extend_from_slice(data);
                return Ok(());
            }
            if data.len() == 1 && version != 7 {
                self.bytes.resize(count, data[0]);
                return Ok(());
            }
        }
        let remember = version == 7 && !single && reusable(data.len(), count);
        let tree = codebook(&mut data, version)?;
        if single {
            tree.expand(data, count, &mut self.bytes)?;
        } else {
            four(&tree, data, count, &mut self.bytes, version == 1)?;
        }
        if version == 7 {
            self.prior = remember.then_some(tree);
        }
        Ok(())
    }
}
