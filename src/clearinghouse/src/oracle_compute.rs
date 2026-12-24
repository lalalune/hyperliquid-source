//! Node #115 oracle price computation 0x38b97a0 (`RE-007`, acceptance issue #3916).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//! Evidence: `research/work-items/RE-007-i3916-risk-oracle-price-compute/` (the #115 bytes of
//! 0x38b97a0 and its lookup, median and round callees interpreted on recorded vectors;
//! `vectors.tsv`).
//!
//! 0x38b97a0 is reached only through slot 0x64e8088, from the oracle price write loop 0x2d193f0
//! and its twin 0x5180e40, once per `(kind, asset, px)` entry; its result is the `px` that
//! [`crate::oracle_write::write_prices`] receives from its closure. The key of both per-entry
//! maps is the 16-byte enum value `(tag 1, kind, asset)`.
//!
//! Observed behaviour, in order:
//! 1. The configuration is the default record at oracle +0x78 (word, f64, mode byte, two bytes),
//!    with fields replaced by an override found under the key in the map at oracle +0x58:
//!    `Option<u64>` at +0x00, `Option<f64>` at +0x10, bytes +0x20 and +0x21 (2 = keep the
//!    default) and the mode byte +0x22 (3 = keep the default).
//! 2. Mode 0 takes a median, mode 1 returns the input price after the steps below, and any
//!    other mode returns the input price at once.
//! 3. The book row `asset % 10000` must exist (`l1/src/books.rs:14:16`); its price comes from
//!    0x38d26a0 (`Book::price`, see RE-010-node115-reference-marks).
//! 4. Kind 0 only: the premium of the asset (map at oracle +0xb0) is `num / den` when
//!    `samples as f64 >= window`, both operands are finite, `|den| >= 1e-15` and the quotient is
//!    finite, else 0. The perp metadata must hold the asset (`l1/src/perp_meta.rs:163:38`).
//!    With `r = clamp(premium, -1, 1)` and `q = -r / (1 + r)` (0 when `|1 + r| < 1e-15` or `q`
//!    is not finite), a `|q| < 0.5` replaces the book price by
//!    `max(1, round(book * (q + 1)) as u64)` (round half away from zero, saturating).
//! 5. The candidates are `[px, book]` and, when the map at oracle +0x18 holds the key with a
//!    nonzero word at value +0x30, that word.
//! 6. 0x3671530 is called with the mode byte, the key, the metadata, the merged configuration
//!    and 1; its f64 result is not read.
//! 7. Mode byte 2 (block +0x38) with an asset other than 125 and 135 builds and drops a Vec of
//!    the nonzero `px` and extra word (0x3d6f370); kind 2 looks the asset up in the set at
//!    oracle +0x150. Neither result is used.
//! 8. Mode 0: the unsigned median of the candidates (floor midpoint for two), or the book price
//!    when that median is 0.
//!
//! Names (`premium`, `extra`, the configuration fields) are inferences; the function of the
//! configuration word, f64 and bytes +0x20/+0x21 is not established (they only reach
//! 0x3671530).

/// The merged configuration as passed to 0x3671530 (24 bytes: +0x00 word, +0x08 f64, +0x10
/// mode, +0x11, +0x12).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PriceConfig {
    pub word: u64,
    pub value: f64,
    pub mode: u8,
    pub byte_a: u8,
    pub byte_b: u8,
}

/// A 0x28-byte value of the map at oracle +0x58.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ConfigOverride {
    pub word: Option<u64>,
    pub value: Option<f64>,
    /// +0x20; 2 keeps the default.
    pub byte_a: u8,
    /// +0x21; 2 keeps the default.
    pub byte_b: u8,
    /// +0x22; 3 keeps the default.
    pub mode: u8,
}

impl ConfigOverride {
    pub fn merge(&self, default: &PriceConfig) -> PriceConfig {
        PriceConfig {
            word: self.word.unwrap_or(default.word),
            value: self.value.unwrap_or(default.value),
            mode: if self.mode == 3 {
                default.mode
            } else {
                self.mode
            },
            byte_a: if self.byte_a == 2 {
                default.byte_a
            } else {
                self.byte_a
            },
            byte_b: if self.byte_b == 2 {
                default.byte_b
            } else {
                self.byte_b
            },
        }
    }
}

/// A 48-byte value of the premium map at oracle +0xb0 (the fields read here).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Premium {
    pub num: f64,
    pub den: f64,
    pub window: f64,
    pub samples: u64,
}

/// `num / den` when the sample count reaches a positive finite window and
/// every value is finite, else 0. A non-positive or non-finite window is
/// never warmed, matching `MarkAverage::value` in the reference-oracle mark
/// computation, which carries the same numerator/denominator/window/samples.
pub fn premium_ratio(p: &Premium) -> f64 {
    if !p.window.is_finite()
        || p.window <= 0.0
        || p.window > p.samples as f64
        || !p.num.is_finite()
        || !p.den.is_finite()
        || 1e-15 > p.den.abs()
    {
        return 0.0;
    }
    let q = p.num / p.den;
    if q.is_finite() {
        q
    } else {
        0.0
    }
}

/// `q = -r / (1 + r)` for `r = clamp(ratio, -1, 1)`; 0 when `|1 + r| < 1e-15` or not finite.
pub fn premium_offset(ratio: f64) -> f64 {
    let r = if -1.0 > ratio { -1.0 } else { ratio };
    let r = if 1.0 < r { 1.0 } else { r };
    let d = 1.0 + r;
    if !d.is_finite() || 1e-15 > d.abs() {
        return 0.0;
    }
    let q = -r / d;
    if q.is_finite() {
        q
    } else {
        0.0
    }
}

/// The kind-0 book price: `Some(max(1, round(book * (q + 1)) as u64))` when `|q| < 0.5`.
pub fn scale_book_price(book: u64, ratio: f64) -> Option<u64> {
    let q = premium_offset(ratio);
    // `q` is finite here, so this is the target's `!(0.5 > |q|)`.
    if q.abs() >= 0.5 {
        return None;
    }
    let y = ((q + 1.0) * book as f64).round();
    let y = if y > 0.0 { y } else { 0.0 };
    Some((y as u64).max(1))
}

/// Unsigned median (0x452aec0): 0 for none, the floor midpoint of the central pair for an even
/// count.
pub fn median_u64(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut v = values.to_vec();
    v.sort_unstable();
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        ((v[n / 2 - 1] as u128 + v[n / 2] as u128) / 2) as u64
    }
}

/// One call's inputs. `config` is the default record merged with the override, if any.
#[derive(Clone, Copy, Debug)]
pub struct ComputeInput {
    pub asset: u64,
    pub px: u64,
    /// Block byte +0x39: 0, 1 or 2 (the write loop's list index).
    pub kind: u8,
    /// Block byte +0x38 (the update's mode byte).
    pub mode_byte: u8,
    pub config: PriceConfig,
    pub books_len: usize,
    pub premium: Option<Premium>,
    pub meta_dex: u64,
    pub meta_len: usize,
    /// Word +0x30 of the value under the key in the map at oracle +0x18 (0 when absent).
    pub extra: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComputePanic {
    /// `l1/src/books.rs:14:16`.
    BookIndex { index: u64, len: u64 },
    /// `l1/src/perp_meta.rs:163:38`.
    PerpMeta,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Computed {
    pub px: u64,
    /// The configuration handed to 0x3671530 (`None` when the mode returned at once).
    pub side: Option<PriceConfig>,
    /// The median 0x452aec0 ran (mode 0).
    pub median: bool,
    /// The discarded collector 0x3d6f370 ran.
    pub collect: bool,
    /// The kind-0 book price was rescaled (the round 0x63efe40 ran).
    pub scaled: bool,
}

/// 0x38b97a0. `book_price(index)` stands for 0x38d26a0 on book row `index`.
pub fn compute_price(
    input: &ComputeInput,
    book_price: impl Fn(usize) -> u64,
) -> Result<Computed, ComputePanic> {
    let median = match input.config.mode {
        0 => true,
        1 => false,
        _ => {
            return Ok(Computed {
                px: input.px,
                side: None,
                median: false,
                collect: false,
                scaled: false,
            })
        }
    };
    let index = input.asset % 10_000;
    if index >= input.books_len as u64 {
        return Err(ComputePanic::BookIndex {
            index,
            len: input.books_len as u64,
        });
    }
    let mut book = book_price(index as usize);
    let mut scaled = false;
    if input.kind == 0 {
        let ratio = input.premium.as_ref().map_or(0.0, premium_ratio);
        if input.asset / 10_000 != input.meta_dex || index >= input.meta_len as u64 {
            return Err(ComputePanic::PerpMeta);
        }
        if let Some(px) = scale_book_price(book, ratio) {
            book = px;
            scaled = true;
        }
    }
    let mut candidates = vec![input.px, book];
    if input.extra != 0 {
        candidates.push(input.extra);
    }
    let collect = input.mode_byte == 2 && input.asset != 135 && input.asset != 125;
    let px = if median {
        match median_u64(&candidates) {
            0 => book,
            m => m,
        }
    } else {
        input.px
    };
    Ok(Computed {
        px,
        side: Some(input.config),
        median,
        collect,
        scaled,
    })
}
