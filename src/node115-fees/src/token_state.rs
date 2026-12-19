//! Field names and JSON form of the per-user token ledger of node #115.
//!
//! The ledger that [`crate::token_ledger`] writes at user value `+0xa0` is the field `"T"` of the
//! `user_states` value of the fee tracker: the FeeTracker serializer `0x3c1cf50` writes
//! `user_states` from `+0xb0` (`0x3c1d06f`), and the value serializer `0x3c1ca20` writes `"T"`
//! from `+0xa0` (`0x3c1ca77`, `0x3c1cc83`) through `0x4655f10`. Each 48-byte cell is written by
//! `0x3c1df50` as an object with the keys `V`, `U`, `C`, `r`, `F` and `T` for words 0 to 5
//! (`+0`, `+8`, `+0x10`, `+0x18`, `+0x20`, `+0x28`); a word equal to 0 is left out. Word 0 (`V`) is
//! the word that `0x3c1a3f0` and the spot credits in `0x3c10000` add to and that the referral
//! selector `0x3c17390` sums ([`crate::referral_volume::TokenVolume::cumulative`]). Word 1 (`U`) is
//! the word `0x3c1a250` adds to, together with the tracker field `collected_builder_fees`
//! (`+0x138`).
//!
//! The `u64` row key is a token index. The perp writer `0x44896f0` passes `+0x58` of its first
//! argument, a Clearinghouse (it reads `usdc_ntl_scale` at `+0x4e0`), and `+0x58` is
//! `meta.collateralToken` (`0x2750910` writes `meta` from `+0`, `0x2924270` writes
//! `collateralToken` from `+0x58`). The spot caller `0x3c10000` passes word 1 of the fill's
//! `spot_infos` row, `tokens[1]` (`0x3c434c0` writes `tokens` from `+0`), the token it also tests
//! against `liquid_quote_tokens`. `RE-004-i3913-token-ledger-fields` holds the evidence and runs
//! `0x3c1df50` and `0x4655f10` as target code; the writers below reproduce their output bytes.

use std::fmt::Write;

/// Wire keys of the six cell words, in serialization order.
pub const WIRE_KEYS: [&str; 6] = ["V", "U", "C", "r", "F", "T"];

/// One 48-byte ledger cell with its wire names. Words 2 to 5 have no interpreted writer here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserTokenState {
    /// Word 0, `V`: cumulative volume summed by the referral selector.
    pub v: u64,
    /// Word 1, `U`: the word credited by `0x3c1a250`.
    pub u: u64,
    /// Word 2, `C`.
    pub c: u64,
    /// Word 3, `r`.
    pub r: u64,
    /// Word 4, `F`.
    pub f: u64,
    /// Word 5, `T`.
    pub t: u64,
}

impl UserTokenState {
    pub fn from_words(words: [u64; 6]) -> Self {
        let [v, u, c, r, f, t] = words;
        Self { v, u, c, r, f, t }
    }

    pub fn words(&self) -> [u64; 6] {
        [self.v, self.u, self.c, self.r, self.f, self.t]
    }

    /// Every word is 0; `0x3c1df50` then writes `{}`.
    pub fn is_empty(&self) -> bool {
        self.words() == [0; 6]
    }

    /// The pretty JSON object `0x3c1df50` writes at indent depth `level`.
    pub fn write_pretty(&self, out: &mut String, indent: &str, level: usize) {
        if self.is_empty() {
            out.push_str("{}");
            return;
        }
        out.push('{');
        let mut first = true;
        for (key, word) in WIRE_KEYS.iter().zip(self.words()) {
            if word == 0 {
                continue;
            }
            if !first {
                out.push(',');
            }
            first = false;
            newline(out, indent, level + 1);
            let _ = write!(out, "\"{key}\": {word}");
        }
        newline(out, indent, level);
        out.push('}');
    }
}

fn newline(out: &mut String, indent: &str, level: usize) {
    out.push('\n');
    for _ in 0..level {
        out.push_str(indent);
    }
}

/// The `"T"` entry `0x4655f10` adds to an open pretty JSON object at depth `level`: a sequence of
/// `[key, cell]` pairs in the ledger's iteration order (deque order from the head, or ascending
/// keys for the tree). `first` is true when no field precedes it in the object.
pub fn write_ledger_field_pretty<I>(
    out: &mut String,
    rows: I,
    indent: &str,
    level: usize,
    first: bool,
) where
    I: IntoIterator<Item = (u64, UserTokenState)>,
{
    if !first {
        out.push(',');
    }
    newline(out, indent, level);
    out.push_str("\"T\": [");
    let mut any = false;
    for (key, cell) in rows {
        if any {
            out.push(',');
        }
        any = true;
        newline(out, indent, level + 1);
        out.push('[');
        newline(out, indent, level + 2);
        let _ = write!(out, "{key},");
        newline(out, indent, level + 2);
        cell.write_pretty(out, indent, level + 2);
        newline(out, indent, level + 1);
        out.push(']');
    }
    if any {
        newline(out, indent, level);
    }
    out.push(']');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cell_and_empty_ledger() {
        let mut out = String::new();
        UserTokenState::default().write_pretty(&mut out, "  ", 1);
        assert_eq!(out, "{}");
        out.clear();
        write_ledger_field_pretty(&mut out, [], "  ", 1, true);
        assert_eq!(out, "\n  \"T\": []");
    }

    #[test]
    fn zero_words_are_left_out() {
        let mut out = String::new();
        UserTokenState::from_words([12345, 0, 10000, 0, 9999, 0]).write_pretty(&mut out, "  ", 1);
        assert_eq!(
            out,
            "{\n    \"V\": 12345,\n    \"C\": 10000,\n    \"F\": 9999\n  }"
        );
    }
}
