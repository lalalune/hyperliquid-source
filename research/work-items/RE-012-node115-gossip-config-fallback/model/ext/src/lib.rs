//! Stand-ins for the cross-crate pieces around gossip_config.rs:113 (MIT).
use std::fmt;
use std::hint::black_box;
use std::sync::Arc;
use parking_lot::RwLock;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Chain { Mainnet, Testnet, Local }

/// 0x48-byte error; 68 variants put the Ok niche of Result<_, NodeError> at tag 0x44.
#[repr(u8)]
pub enum NodeError {
    Wide(String, String, u64, u64),
    V1(String),
    U2,
    V3(String),
    U4,
    V5(String),
    U6,
    V7(String),
    U8,
    V9(String),
    U10,
    V11(String),
    U12,
    V13(String),
    U14,
    V15(String),
    U16,
    V17(String),
    U18,
    V19(String),
    U20,
    V21(String),
    U22,
    V23(String),
    U24,
    V25(String),
    U26,
    V27(String),
    U28,
    V29(String),
    U30,
    V31(String),
    U32,
    V33(String),
    U34,
    V35(String),
    U36,
    V37(String),
    U38,
    V39(String),
    U40,
    V41(String),
    U42,
    V43(String),
    U44,
    V45(String),
    U46,
    V47(String),
    U48,
    V49(String),
    U50,
    V51(String),
    U52,
    V53(String),
    U54,
    V55(String),
    U56,
    V57(String),
    U58,
    V59(String),
    U60,
    V61(String),
    U62,
    V63(String),
    U64,
    V65(String),
    U66,
    V67(String),
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::Wide(a, b, c, d) => write!(f, "wide {a} {b} {c} {d}"),
            NodeError::V1(s) => write!(f, "v1 {s}"),
            NodeError::U2 => f.write_str("u2"),
            NodeError::V3(s) => write!(f, "v3 {s}"),
            NodeError::U4 => f.write_str("u4"),
            NodeError::V5(s) => write!(f, "v5 {s}"),
            NodeError::U6 => f.write_str("u6"),
            NodeError::V7(s) => write!(f, "v7 {s}"),
            NodeError::U8 => f.write_str("u8"),
            NodeError::V9(s) => write!(f, "v9 {s}"),
            NodeError::U10 => f.write_str("u10"),
            NodeError::V11(s) => write!(f, "v11 {s}"),
            NodeError::U12 => f.write_str("u12"),
            NodeError::V13(s) => write!(f, "v13 {s}"),
            NodeError::U14 => f.write_str("u14"),
            NodeError::V15(s) => write!(f, "v15 {s}"),
            NodeError::U16 => f.write_str("u16"),
            NodeError::V17(s) => write!(f, "v17 {s}"),
            NodeError::U18 => f.write_str("u18"),
            NodeError::V19(s) => write!(f, "v19 {s}"),
            NodeError::U20 => f.write_str("u20"),
            NodeError::V21(s) => write!(f, "v21 {s}"),
            NodeError::U22 => f.write_str("u22"),
            NodeError::V23(s) => write!(f, "v23 {s}"),
            NodeError::U24 => f.write_str("u24"),
            NodeError::V25(s) => write!(f, "v25 {s}"),
            NodeError::U26 => f.write_str("u26"),
            NodeError::V27(s) => write!(f, "v27 {s}"),
            NodeError::U28 => f.write_str("u28"),
            NodeError::V29(s) => write!(f, "v29 {s}"),
            NodeError::U30 => f.write_str("u30"),
            NodeError::V31(s) => write!(f, "v31 {s}"),
            NodeError::U32 => f.write_str("u32"),
            NodeError::V33(s) => write!(f, "v33 {s}"),
            NodeError::U34 => f.write_str("u34"),
            NodeError::V35(s) => write!(f, "v35 {s}"),
            NodeError::U36 => f.write_str("u36"),
            NodeError::V37(s) => write!(f, "v37 {s}"),
            NodeError::U38 => f.write_str("u38"),
            NodeError::V39(s) => write!(f, "v39 {s}"),
            NodeError::U40 => f.write_str("u40"),
            NodeError::V41(s) => write!(f, "v41 {s}"),
            NodeError::U42 => f.write_str("u42"),
            NodeError::V43(s) => write!(f, "v43 {s}"),
            NodeError::U44 => f.write_str("u44"),
            NodeError::V45(s) => write!(f, "v45 {s}"),
            NodeError::U46 => f.write_str("u46"),
            NodeError::V47(s) => write!(f, "v47 {s}"),
            NodeError::U48 => f.write_str("u48"),
            NodeError::V49(s) => write!(f, "v49 {s}"),
            NodeError::U50 => f.write_str("u50"),
            NodeError::V51(s) => write!(f, "v51 {s}"),
            NodeError::U52 => f.write_str("u52"),
            NodeError::V53(s) => write!(f, "v53 {s}"),
            NodeError::U54 => f.write_str("u54"),
            NodeError::V55(s) => write!(f, "v55 {s}"),
            NodeError::U56 => f.write_str("u56"),
            NodeError::V57(s) => write!(f, "v57 {s}"),
            NodeError::U58 => f.write_str("u58"),
            NodeError::V59(s) => write!(f, "v59 {s}"),
            NodeError::U60 => f.write_str("u60"),
            NodeError::V61(s) => write!(f, "v61 {s}"),
            NodeError::U62 => f.write_str("u62"),
            NodeError::V63(s) => write!(f, "v63 {s}"),
            NodeError::U64 => f.write_str("u64"),
            NodeError::V65(s) => write!(f, "v65 {s}"),
            NodeError::U66 => f.write_str("u66"),
            NodeError::V67(s) => write!(f, "v67 {s}"),
        }
    }
}

#[repr(C)]
pub struct Holder { pub version: u64, pub tracker: Tracker }
pub struct FileSpec { pub path: String, pub required: bool }
pub struct Tracker { pub path: String, pub ips: Vec<u64>, pub hook: Option<Box<dyn std::any::Any + Send + Sync>>, pub w: [u64; 10] }
impl Tracker { pub fn with(c: u64) -> Tracker { Tracker { path: String::new(), ips: Vec::new(), hook: None, w: [c; 10] } } }

#[inline(never)]
pub fn load_gossip_config(chain: Chain, path: Option<String>) -> Result<Arc<RwLock<Holder>>, NodeError> {
    let g: fn(Chain, &Option<String>) -> Result<Arc<RwLock<Holder>>, NodeError> = black_box(|c, p| {
        if p.is_some() { return Ok(Arc::new(RwLock::new(Holder { version: 0, tracker: Tracker::with(c as u64) }))); }
        Err(NodeError::V1(String::from("x")))
    });
    g(chain, &path)
}

impl fmt::Debug for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

#[inline(never)]
pub fn make_err(i: u64) -> NodeError { black_box(if i == 0 { NodeError::Wide(String::new(), String::new(), i, i) } else { NodeError::V1(String::new()) }) }
