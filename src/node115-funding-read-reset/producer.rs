//! The selected begin-block premium collector returns 24-byte key/tag/value rows.
use crate::Row;
use std::collections::BTreeMap;
use std::num::NonZeroU64;

/// Both observed layouts store an interval divisor followed by a last-bucket
/// word. Zero would fault at the native division instruction.
pub struct SampleInterval {
    pub milliseconds: NonZeroU64,
    pub last_bucket: u64,
}

impl SampleInterval {
    /// The native caller commits an advance before visiting any paired rows.
    pub fn begin(&mut self, projected_millis: i64) -> bool {
        let bucket = projected_millis.max(0) as u64 / self.milliseconds.get();
        if bucket <= self.last_bucket {
            return false;
        }
        self.last_bucket = bucket;
        true
    }
}

/// Words in native list order. Tag zero carries raw premium bits, tag two
/// ends this row, and the other tags take the conditional auxiliary route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectedPremium {
    pub key: u64,
    pub tag: u64,
    pub word: u64,
}

impl CollectedPremium {
    /// The scalar collector projects the optional premium or the original
    /// oracle word into the same input format consumed by both bridge callers.
    pub fn from_result(key: u64, oracle_word: u64, premium: Option<f64>) -> Self {
        match premium {
            Some(value) => Self {
                key,
                tag: 0,
                word: value.to_bits(),
            },
            None => Self {
                key,
                tag: 1,
                word: oracle_word,
            },
        }
    }
}

impl Row {
    /// Apply a single returned list in order. Supply the auxiliary map only
    /// for the native sentinel configuration of the paired metadata row.
    pub fn apply_premiums(
        &mut self,
        records: &[CollectedPremium],
        mut auxiliary: Option<&mut BTreeMap<u64, u64>>,
    ) {
        for record in records {
            match record.tag {
                0 => self
                    .samples
                    .entry(record.key)
                    .or_default()
                    .push(f64::from_bits(record.word)),
                2 => break,
                _ => {
                    if let Some(map) = auxiliary.as_deref_mut() {
                        map.insert(record.key, record.word);
                    }
                }
            }
        }
    }
}

/// Logical exits from the scalar collector. The native bounds failures panic.
#[derive(Debug, PartialEq, Eq)]
pub enum FoldError<E> {
    Book { index: usize, len: usize },
    Oracle { index: usize, len: usize },
    Premium(E),
}

impl CollectedPremium {
    /// Fold one ordered asset slice into the incoming folder (0x24e5d00).
    /// The callback receives the full asset, local book and raw oracle word.
    /// Only a normal return yields a folder for the sample writer.
    pub fn fold<B, E>(
        mut folder: Vec<Self>,
        assets: &[u64],
        excluded: &std::collections::BTreeSet<u64>,
        books: &[B],
        oracles: &[u64],
        mut premium: impl FnMut(u64, &B, u64) -> Result<Option<f64>, E>,
    ) -> Result<Vec<Self>, FoldError<E>> {
        for &asset in assets {
            if excluded.contains(&asset) {
                continue;
            }
            let index = (asset % 10_000) as usize;
            let book = books.get(index).ok_or(FoldError::Book {
                index,
                len: books.len(),
            })?;
            let &oracle = oracles.get(index).ok_or(FoldError::Oracle {
                index,
                len: oracles.len(),
            })?;
            let value = premium(asset, book, oracle).map_err(FoldError::Premium)?;
            folder.push(Self::from_result(asset, oracle, value));
        }
        Ok(folder)
    }
}
