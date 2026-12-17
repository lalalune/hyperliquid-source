//! Node #115 oracle mark of one asset, read through its dex's clearinghouse.
//!
//! Inlined into the lazy mark inserts 0x2422fe0, 0x4da3d30 and 0x4da45a0.
use crate::oracle_notional::State;

/// Assets per dex. The quotient selects the dex, the remainder the row.
const ASSETS_PER_DEX: u64 = 10_000;

/// Error kinds whose owned payloads the drop glue at 0x44e0810 releases.
/// Only kinds needed here or with an established plain string payload are
/// listed. The glue also handles nested kinds that are not modelled.
#[derive(Debug)]
#[repr(u16)]
pub enum Error {
    Text3e(String) = 0x3e,
    Text52(String) = 0x52,
    Text68(String) = 0x68,
    Text86(String) = 0x86,
    Decode(Box<DecodeError>) = 0xc2,
    TextF0(String) = 0xf0,
    /// The glue frees a byte buffer, then a buffer of 16-byte elements.
    Rows(String, Vec<[u64; 2]>) = 0x105,
    UnknownDex = 0x156,
    /// Reserves the observed 0x70-byte, 16-aligned envelope.
    Envelope([u128; 6]) = 0,
}

/// The glue frees 40 bytes after releasing tag 0's bytes or tag 1's I/O
/// error. This is the layout of `serde_json::Error`; the crate is inferred.
#[derive(Debug)]
pub struct DecodeError {
    pub code: DecodeCode,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug)]
pub enum DecodeCode {
    Message(Box<str>),
    Io(std::io::Error),
    /// Other tags own nothing.
    Syntax,
    Eof,
}

/// One dex's clearinghouse, 0x510 bytes.
#[repr(C)]
pub struct Clearinghouse {
    pub state: State,
    pub suffix: [u64; 118],
}

impl Clearinghouse {
    /// Panics if the asset's local index has no oracle row.
    #[inline]
    pub fn mark(&self, asset: &u64) -> u64 {
        let asset = *asset;
        let rows = self.state.oracle.as_slice();
        rows[(asset % ASSETS_PER_DEX) as usize].mark.cast_unsigned()
    }
}

/// An owner of the dex list, which follows `N` words not modelled here.
#[repr(C)]
pub struct Dexes<const N: usize> {
    pub prefix: [u64; N],
    pub clearinghouses: Vec<Clearinghouse>,
}

/// Owner read by 0x2422fe0 and 0x4da3d30 (vector at +0x7c0).
pub type ExchangeDexes = Dexes<248>;
/// Owner read by 0x4da45a0 (vector at +0x1330).
pub type WideDexes = Dexes<614>;

impl<const N: usize> Dexes<N> {
    /// Panics if the asset names a dex that does not exist.
    #[inline]
    pub fn clearinghouse(&self, asset: &u64) -> &Clearinghouse {
        self.clearinghouses
            .get((*asset / ASSETS_PER_DEX) as usize)
            .ok_or(Error::UnknownDex)
            .unwrap()
    }

    #[inline]
    pub fn mark(&self, asset: &u64) -> u64 {
        self.clearinghouse(asset).mark(asset)
    }
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Error>() == 0x70 && align_of::<Error>() == 16);
    assert!(size_of::<DecodeError>() == 0x28);
    assert!(size_of::<Clearinghouse>() == 0x510);
    assert!(offset_of!(State, oracle) == 0x148);
    assert!(offset_of!(ExchangeDexes, clearinghouses) == 0x7c0);
    assert!(offset_of!(WideDexes, clearinghouses) == 0x1330);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle_notional::{OracleRow, Sizes};

    fn dexes(marks: &[&[i64]]) -> ExchangeDexes {
        let clearinghouses = marks
            .iter()
            .map(|marks| Clearinghouse {
                state: State {
                    prefix: [0; 30],
                    sizes: Sizes::Flat(Default::default()),
                    middle: [0; 7],
                    oracle: marks
                        .iter()
                        .map(|&mark| OracleRow {
                            prefix: [0; 4],
                            mark,
                            suffix: [0; 7],
                        })
                        .collect(),
                },
                suffix: [0; 118],
            })
            .collect();
        Dexes {
            prefix: [0; 248],
            clearinghouses,
        }
    }

    #[test]
    fn quotient_selects_the_dex_and_remainder_the_row() {
        let d = dexes(&[&[5, 6], &[7, 8, 9]]);
        for (asset, mark) in [(0, 5), (1, 6), (10_000, 7), (10_002, 9)] {
            assert_eq!(d.mark(&asset), mark);
        }
    }

    #[test]
    #[should_panic(expected = "UnknownDex")]
    fn the_first_asset_past_the_last_dex_panics() {
        dexes(&[&[5]]).mark(&10_000);
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn a_missing_row_does_not_spill_into_the_next_dex() {
        dexes(&[&[5], &[7, 8]]).mark(&1);
    }
}
