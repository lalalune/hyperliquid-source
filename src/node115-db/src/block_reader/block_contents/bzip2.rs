//! RocksDB tag 3. Decode one BZip2 stream, as at node #115 0x616cb18.
//! Output limits also apply when the size prefix understates the decoded size.
use super::ContentsError::{self, Allocation, InvalidBzip2, OutputLimit};
use node115_block_handle_codec::decode_varint64;

type Result<T> = std::result::Result<T, ContentsError>;

pub(super) fn decode(data: &[u8], version: u32, limit: usize) -> Result<Vec<u8>> {
    let (stream, hint) = if version < 2 {
        (data, None)
    } else {
        let (value, used) = decode_varint64(&data[..data.len().min(5)], 0).ok_or(InvalidBzip2)?;
        let size = value as u32 as usize;
        if size > limit {
            return Err(OutputLimit { size, limit });
        }
        (&data[used..], Some(size))
    };
    if stream.len() > u32::MAX as usize {
        return Err(InvalidBzip2);
    }
    let ([b'B', b'Z', b'h', level @ b'1'..=b'9'], rest) =
        stream.split_first_chunk::<4>().ok_or(InvalidBzip2)?
    else {
        return Err(InvalidBzip2);
    };
    let block_limit = usize::from(*level - b'0') * 100_000;
    // The native growth step truncates 1.2 * capacity. At 0..=4 that
    // cannot make progress. Accept those hints only if the stream fits.
    let ceiling = hint.filter(|&n| n < 5).unwrap_or(u32::MAX as usize);
    let output = Output {
        bytes: Vec::new(),
        limit,
        ceiling,
    };
    let mut bits = Bits {
        rest,
        word: 0,
        left: 0,
    };
    read_stream(&mut bits, block_limit, output)
}

fn read_stream(bits: &mut Bits<'_>, block_limit: usize, mut output: Output) -> Result<Vec<u8>> {
    let mut column = Vec::new();
    let mut combined = 0u32;
    loop {
        let marker = (bits.take(24)?, bits.take(24)?);
        let expected = bits.take(32)?;
        match marker {
            (0x177245, 0x385090) if expected == combined => return Ok(output.bytes),
            (0x314159, 0x265359) => {
                let randomized = bits.take(1)? != 0;
                let origin = bits.take(24)? as usize;
                read_column(bits, &mut column, block_limit)?;
                let crc = output.inverse(&mut column, origin, randomized)?;
                if crc != expected {
                    return Err(InvalidBzip2);
                }
                combined = combined.rotate_left(1) ^ crc;
            }
            _ => return Err(InvalidBzip2),
        }
    }
}

// Refill only on demand, including the last partial byte at end of stream.
struct Bits<'a> {
    rest: &'a [u8],
    word: u64,
    left: u32,
}

impl Bits<'_> {
    fn take(&mut self, n: u32) -> Result<u32> {
        while self.left < n {
            let (byte, rest) = self.rest.split_first().ok_or(InvalidBzip2)?;
            self.rest = rest;
            self.word = (self.word << 8) | u64::from(*byte);
            self.left += 8;
        }
        self.left -= n;
        Ok(((self.word >> self.left) & ((1_u64 << n) - 1)) as u32)
    }
}

const SYMBOLS: usize = 258; // Byte alphabet plus two run symbols and EOB, minus front.
const MAX_BITS: usize = 20;

#[derive(Clone, Copy)]
struct Code {
    counts: [u16; MAX_BITS + 1],
    order: [u16; SYMBOLS],
}

impl Code {
    const EMPTY: Self = Self {
        counts: [0; MAX_BITS + 1],
        order: [0; SYMBOLS],
    };

    fn read(&mut self, bits: &mut Bits<'_>, size: usize) -> Result<()> {
        let mut lengths = [0u8; SYMBOLS];
        let mut length = bits.take(5)? as usize;
        for item in &mut lengths[..size] {
            loop {
                if !(1..=MAX_BITS).contains(&length) {
                    return Err(InvalidBzip2);
                }
                if bits.take(1)? == 0 {
                    break;
                }
                if bits.take(1)? == 0 {
                    length += 1
                } else {
                    length -= 1
                }
            }
            *item = length as u8;
            self.counts[length] += 1;
        }
        // Canonical codes are sorted first by width, then by symbol.
        // libbzip2 can accept unused oversubscribed tables. Validate each
        // selected prefix at symbol lookup instead of imposing a global sum.
        let mut index = 0;
        for width in 1..=MAX_BITS {
            for (symbol, &length) in lengths[..size].iter().enumerate() {
                if usize::from(length) == width {
                    self.order[index] = symbol as u16;
                    index += 1;
                }
            }
        }
        Ok(())
    }

    fn symbol(&self, bits: &mut Bits<'_>) -> Result<usize> {
        let mut position = 0;
        let mut offset = 0;
        for &count in &self.counts[1..] {
            position = position * 2 + bits.take(1)? as usize;
            if position < usize::from(count) {
                return Ok(usize::from(self.order[offset + position]));
            }
            position -= usize::from(count);
            offset += usize::from(count);
        }
        Err(InvalidBzip2)
    }
}

fn reserve<T>(vec: &mut Vec<T>, required: usize, bound: usize) -> Result<()> {
    if required > vec.capacity() {
        let next = required
            .max(vec.len().saturating_mul(2))
            .max(256)
            .min(bound);
        vec.try_reserve_exact(next - vec.len())
            .map_err(|_| Allocation)?;
    }
    Ok(())
}

// Reconstruct the last column of the sorted rotations. Selectors and
// palette indices use separate move-to-front lists.
fn read_column(bits: &mut Bits<'_>, column: &mut Vec<u32>, bound: usize) -> Result<()> {
    let groups = bits.take(16)?;
    let mut palette = [0u8; 256];
    let mut used = 0;
    for group in 0..16 {
        if groups & (0x8000 >> group) != 0 {
            let mask = bits.take(16)?;
            for low in 0..16 {
                if mask & (0x8000 >> low) != 0 {
                    palette[used] = group * 16 + low;
                    used += 1;
                }
            }
        }
    }
    let trees = bits.take(3)? as usize;
    let count = bits.take(15)? as usize;
    if used == 0 || !(2..=6).contains(&trees) || count == 0 {
        return Err(InvalidBzip2);
    }
    // libbzip2 1.0.8 consumes excess unary codes, then clips the count.
    let mut selectors = [0u8; 18_002];
    let mut ranks = [0u8, 1, 2, 3, 4, 5];
    for i in 0..count {
        let mut index = 0;
        while bits.take(1)? != 0 {
            index += 1;
            if index >= trees {
                return Err(InvalidBzip2);
            }
        }
        if let Some(slot) = selectors.get_mut(i) {
            ranks[..=index].rotate_right(1);
            *slot = ranks[0];
        }
    }
    let mut codes = [Code::EMPTY; 6];
    for code in &mut codes[..trees] {
        code.read(bits, used + 2)?;
    }
    column.clear();
    let mut weight = 1;
    for &t in selectors.iter().take(count) {
        for _ in 0..50 {
            let symbol = codes[usize::from(t)].symbol(bits)?;
            let repeat = match symbol {
                0 | 1 => {
                    let n = weight * (symbol + 1);
                    weight *= 2;
                    n
                }
                end if end == used + 1 => return Ok(()),
                rank => {
                    palette[..rank].rotate_right(1);
                    weight = 1;
                    1
                }
            };
            // A successful iteration bounds both the length and the next
            // binary run weight, even for malformed streams of run symbols.
            let next = column.len() + repeat;
            if next > bound {
                return Err(InvalidBzip2);
            }
            reserve(column, next, bound)?;
            column.resize(next, u32::from(palette[0]));
        }
    }
    Err(InvalidBzip2)
}

struct Output {
    bytes: Vec<u8>,
    limit: usize,
    ceiling: usize,
}

impl Output {
    fn push(&mut self, byte: u8, count: usize) -> Result<()> {
        let size = self.bytes.len().checked_add(count).ok_or(InvalidBzip2)?;
        if size > self.limit {
            return Err(OutputLimit {
                size,
                limit: self.limit,
            });
        }
        if size > self.ceiling {
            return Err(InvalidBzip2);
        }
        reserve(&mut self.bytes, size, self.limit.min(self.ceiling))?;
        self.bytes.resize(size, byte);
        Ok(())
    }

    fn inverse(&mut self, column: &mut [u32], origin: usize, randomized: bool) -> Result<u32> {
        if origin >= column.len() {
            return Err(InvalidBzip2);
        }
        // Each stable occurrence rank identifies its row in the sorted
        // first column. Pack the inverse mapping above the low byte.
        let mut cursor = [0usize; 256];
        for &byte in column.iter() {
            cursor[byte as usize] += 1;
        }
        let mut sum = 0;
        for entry in &mut cursor {
            let count = *entry;
            *entry = sum;
            sum += count;
        }
        for row in 0..column.len() {
            let slot = &mut cursor[column[row] as u8 as usize];
            column[*slot] |= (row as u32) << 8;
            *slot += 1;
        }
        let start = self.bytes.len();
        let mut row = origin;
        let mut previous = 0;
        let mut repeats = 0;
        let mut countdown = 0;
        let mut index = 0;
        for _ in 0..column.len() {
            row = (column[row] >> 8) as usize;
            let mut byte = column[row] as u8;
            if randomized {
                if countdown == 0 {
                    countdown = RANDOM_OFFSETS[index];
                    index = (index + 1) % RANDOM_OFFSETS.len();
                }
                countdown -= 1;
                byte ^= u8::from(countdown == 1);
            }
            if repeats == 4 {
                self.push(previous, usize::from(byte))?;
                repeats = 0;
            } else {
                self.push(byte, 1)?;
                repeats = if byte == previous { repeats + 1 } else { 1 };
                previous = byte;
            }
        }
        if repeats == 4 {
            return Err(InvalidBzip2);
        }
        Ok(crc(&self.bytes[start..]))
    }
}

fn crc(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut n = 0;
        while n < 256 {
            let mut v = (n as u32) << 24;
            let mut bit = 0;
            while bit < 8 {
                v = (v << 1) ^ if v >> 31 != 0 { 0x04c11db7 } else { 0 };
                bit += 1;
            }
            table[n] = v;
            n += 1;
        }
        table
    };
    let mut state = !0u32;
    for &b in bytes {
        let index = (state >> 24) as u8 ^ b;
        state = (state << 8) ^ TABLE[usize::from(index)];
    }
    !state
}

// The following 512 protocol values are the original BZ2_rNums data from
// bzip2-sys 0.1.13+1.0.8, bzip2-1.0.8/randtable.c, reformatted for Rust.
// The decoder above is an independent implementation. License for the data:
// --------------------------------------------------------------------------
//
// This program, "bzip2", the associated library "libbzip2", and all
// documentation, are copyright (C) 1996-2019 Julian R Seward.  All
// rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
//
// 2. The origin of this software must not be misrepresented; you must
//    not claim that you wrote the original software.  If you use this
//    software in a product, an acknowledgment in the product
//    documentation would be appreciated but is not required.
//
// 3. Altered source versions must be plainly marked as such, and must
//    not be misrepresented as being the original software.
//
// 4. The name of the author may not be used to endorse or promote
//    products derived from this software without specific prior written
//    permission.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
// OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
// DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
// GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// Julian Seward, jseward@acm.org
// bzip2/libbzip2 version 1.0.8 of 13 July 2019
//
// --------------------------------------------------------------------------
const RANDOM_OFFSETS: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949,
    214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680,
    480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807,
    591, 733, 623, 150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476,
    693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874,
    474, 882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533,
    221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163,
    354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68,
    770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715,
    67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940,
    652, 934, 970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820,
    908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623, 680, 81, 927, 626,
    789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170, 774, 972, 275, 999, 639, 495,
    78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612, 669, 112, 134, 694, 363, 992,
    809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511,
    655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700, 946, 670, 656,
    610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879,
    194, 572, 640, 724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679, 297,
    59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329,
    343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430,
    305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790,
    288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293,
    465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286,
    215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645,
    210, 389, 550, 919, 135, 780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713,
    857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bzip2_first_stream_stops_before_tail() {
        // libbzip2 level 1, one X, following the four-byte BZh1 header.
        let input = [
            0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xef, 0x68, 0x6, 0xf4, 0x0, 0x0, 0x0, 0x2, 0x0,
            0x0, 0x40, 0x20, 0x0, 0x21, 0x18, 0x46, 0x82, 0xee, 0x48, 0xa7, 0xa, 0x12, 0x1d, 0xed,
            0x0, 0xde, 0x80, 0x54, 0x41, 0x49, 0x4c,
        ];
        let mut bits = Bits {
            rest: &input,
            word: 0,
            left: 0,
        };
        let output = Output {
            bytes: Vec::new(),
            limit: 1,
            ceiling: 1,
        };
        assert_eq!(read_stream(&mut bits, 100_000, output).unwrap(), b"X");
        assert_eq!(bits.rest, b"TAIL");
        assert!(bits.left < 8);
    }

    #[test]
    fn bzip2_protocol_constants() {
        assert_eq!(crc(b"123456789"), 0xfc89_1918);
        let fingerprint = RANDOM_OFFSETS
            .iter()
            .fold(0u64, |n, &offset| n.rotate_left(7) ^ u64::from(offset));
        assert_eq!(fingerprint, 0xe510_deaa_ee6f_6975);
        assert_eq!(
            RANDOM_OFFSETS
                .iter()
                .copied()
                .map(usize::from)
                .sum::<usize>(),
            278_212
        );
    }
}
