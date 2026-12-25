//! node 115 0x4201850 (issue 3920, MIT): one response row with its margin mode name, the named
//! signed amounts of its rows and two amounts scaled by 1e6.
use crate::amounts::{AmountMeta, AmountRow};

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MarginMode {
    Cross = 0,
    Isolated = 1,
}

/// Observed fields only: mode tag at +0, rows Vec at +0x10, u64 at +0x30, i64 at +0x38.
#[repr(C)]
pub struct Source {
    pub mode: MarginMode,
    pub pad: [u64; 1],
    pub rows: Vec<AmountRow>,
    pub pad2: u64,
    pub a: u64,
    pub b: i64,
}

/// The node writes tag 0x800000000000000a: variant 10 of an enum whose dataful variant has a Vec
/// capacity at offset 0. Only the size and that niche are modelled.
pub enum Resp {
    V0, V1, V2, V3, V4, V5, V6, V7, V8, V9,
    #[cfg(not(fields_last))]
    Summary { a: f64, b: f64, mode: String, amounts: Vec<(String, f64)> },
    /// Control: the same layout declared with the scaled values last stores them last.
    #[cfg(fields_last)]
    Summary { mode: String, amounts: Vec<(String, f64)>, a: f64, b: f64 },
    Data(Vec<u8>, [u64; 6]),
}

pub fn summary(src: &Source, meta: &AmountMeta) -> Resp {
    #[cfg(not(shared_str))]
    let mode = match src.mode {
        MarginMode::Isolated => "Isolated".to_string(),
        MarginMode::Cross => "Cross".to_string(),
    };
    /// Control: selecting the str first gives one allocation and a memcpy.
    #[cfg(shared_str)]
    let mode = match src.mode {
        MarginMode::Isolated => "Isolated",
        MarginMode::Cross => "Cross",
    }
    .to_string();
    let (a, b) = (src.a, src.b);
    Resp::Summary {
        mode,
        a: a as f64 / 1e6,
        b: b as f64 / 1e6,
        amounts: meta.named_amounts(&src.rows),
    }
}
