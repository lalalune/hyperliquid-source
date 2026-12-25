//! Literal sections keep their last Huffman tree until the frame ends.
use super::{InvalidZstd, Result, Reverse, byte, fse, number, room, take};

#[derive(Default)]
pub(super) struct Literals {
    tree: Option<Tree>,
    bytes: Vec<u8>,
}

impl Literals {
    pub(super) fn load_tree(&mut self, input: &mut &[u8]) -> Result<()> {
        self.tree = Some(Tree::read(input)?);
        Ok(())
    }

    pub(super) fn read(&mut self, input: &mut &[u8], limit: usize) -> Result<&[u8]> {
        let first = *input.first().ok_or(InvalidZstd)?;
        let kind = first & 3;
        let format = (first >> 2) & 3;
        self.bytes.clear();
        if kind < 2 {
            let (header, shift) = match format {
                1 => (2, 4),
                3 => (3, 4),
                _ => (1, 3),
            };
            let count = number(input, header)? >> shift;
            room(&mut self.bytes, count, limit)?;
            if kind == 0 {
                self.bytes.extend_from_slice(take(input, count)?);
            } else {
                self.bytes.resize(count, byte(input)?);
            }
        } else {
            let width = [10, 10, 14, 18][usize::from(format)];
            let header = number(input, (4 + 2 * width) / 8)? >> 4;
            let count = header & ((1usize << width) - 1);
            let mut data = take(input, header >> width)?;
            if count > limit || (format != 0 && count < 6) {
                return Err(InvalidZstd);
            }
            if kind == 2 {
                self.tree = Some(Tree::read(&mut data)?);
            }
            let tree = self.tree.as_ref().ok_or(InvalidZstd)?;
            room(&mut self.bytes, count, limit)?;
            if format == 0 {
                tree.expand(data, count, &mut self.bytes)?;
            } else {
                // Three stream lengths precede four independently terminated streams.
                let chunk = count.div_ceil(4);
                let short = count.checked_sub(3 * chunk).ok_or(InvalidZstd)?;
                let mut jumps = take(&mut data, 6)?;
                for _ in 0..3 {
                    let n = number(&mut jumps, 2)?;
                    tree.expand(take(&mut data, n)?, chunk, &mut self.bytes)?;
                }
                tree.expand(data, short, &mut self.bytes)?;
            }
        }
        Ok(&self.bytes)
    }
}

#[derive(Clone, Copy, Default)]
struct Leaf {
    symbol: u8,
    width: u8,
}

pub(super) struct Tree<const SLOTS: usize = 2048> {
    depth: u8,
    leaves: [Leaf; SLOTS],
}

impl<const SLOTS: usize> Tree<SLOTS> {
    fn read(input: &mut &[u8]) -> Result<Self> {
        let header = byte(input)?;
        let mut weights = [0u8; 256];
        let explicit = if header >= 128 {
            let n = usize::from(header) - 127;
            let data = take(input, n.div_ceil(2))?;
            for (i, weight) in weights[..n].iter_mut().enumerate() {
                *weight = if i % 2 == 0 {
                    data[i / 2] >> 4
                } else {
                    data[i / 2] & 15
                };
            }
            n
        } else {
            fse::weights(take(input, usize::from(header))?, &mut weights)?
        };
        Self::from_weights(weights, explicit)
    }

    pub(super) fn from_weights(mut weights: [u8; 256], explicit: usize) -> Result<Self> {
        if explicit >= weights.len() {
            return Err(InvalidZstd);
        }
        // Each nonzero weight w occupies 2^(w-1) prefix slots. Exactly
        // one unlisted symbol must complete the next power of two.
        let mut total = 0usize;
        for &w in &weights[..explicit] {
            if u32::from(w) > SLOTS.ilog2() {
                return Err(InvalidZstd);
            }
            if w != 0 {
                total += 1usize << (w - 1);
            }
        }
        if !(1..SLOTS).contains(&total) {
            return Err(InvalidZstd);
        }
        let depth = total.ilog2() as u8 + 1;
        let missing = (1usize << depth) - total;
        if !missing.is_power_of_two() {
            return Err(InvalidZstd);
        }
        weights[explicit] = missing.ilog2() as u8 + 1;
        let pairs = weights.iter().filter(|&&w| w == 1).count();
        if pairs < 2 || pairs % 2 != 0 {
            return Err(InvalidZstd);
        }
        let mut leaves = [Leaf::default(); SLOTS];
        let mut start = 0;
        for rank in 1..=depth {
            let width = depth + 1 - rank;
            for (symbol, &weight) in weights[..=explicit].iter().enumerate() {
                if weight == rank {
                    let end = start + (1usize << (rank - 1));
                    leaves[start..end].fill(Leaf {
                        symbol: symbol as u8,
                        width,
                    });
                    start = end;
                }
            }
        }
        Ok(Self { depth, leaves })
    }

    pub(super) fn symbol(&self, bits: &mut Reverse<'_>) -> Result<u8> {
        let leaf = self.leaves[bits.prefix(self.depth)];
        bits.advance(leaf.width)?;
        Ok(leaf.symbol)
    }

    pub(super) fn expand(&self, data: &[u8], count: usize, output: &mut Vec<u8>) -> Result<()> {
        let mut bits = Reverse::new(data)?;
        for _ in 0..count {
            output.push(self.symbol(&mut bits)?);
        }
        bits.finish()
    }
}
