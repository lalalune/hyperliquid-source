//! Risk types whose dyn serde::de::Expected and dyn Debug vtables node #115 keeps (issue 3916).
//! Field types are opaque stand-ins with the #115 size and alignment; only the vtable words and the
//! slot function of each risk type are compared.
use core::fmt;
use core::num::NonZeroU32;
use serde_core::de::{Expected, Visitor};

macro_rules! visitor {
    ($t:ident, $s:literal, $f:ident) => {
        pub struct $t;
        impl<'de> Visitor<'de> for $t {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str($s)
            }
        }
        #[inline(never)]
        pub fn $f() -> &'static dyn Expected {
            &$t
        }
    };
}
visitor!(UserStateVisitor, "struct UserState", expected_0);
visitor!(FundingTrackerVisitor, "struct FundingTracker", expected_1);
visitor!(OracleKindMapVisitor, "tuple struct OracleKindMap", expected_2);
visitor!(OracleKindVisitor, "enum OracleKind", expected_3);
visitor!(LeverageIsolatedVisitor, "struct variant Leverage::Isolated", expected_4);
visitor!(ReferenceOracleModeVisitor, "enum ReferenceOracleMode", expected_5);

/// Stand-in for the 8-byte fixed-point field types (their Debug is not compared here).
pub struct Fx(pub u64);
impl fmt::Debug for Fx {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", core::hint::black_box(self.0))
    }
}

#[derive(Debug)]
pub struct RawLeverage(pub NonZeroU32);

#[derive(Debug)]
pub struct MarginTableId(pub NonZeroU32);

#[derive(Debug)]
pub enum PositionIndex {
    Cross,
    Isolated { asset: usize },
}

#[derive(Debug)]
pub enum Leverage {
    Cross(RawLeverage),
    Isolated { leverage: RawLeverage, raw_usd: Fx },
}

#[derive(Debug)]
pub struct CumFunding {
    pub all_time: Fx,
    pub since_open: Fx,
    pub since_change: Fx,
}

pub struct All {
    pub raw: RawLeverage,
    pub table: MarginTableId,
    pub index: PositionIndex,
    pub leverage: Leverage,
    pub funding: CumFunding,
}

#[inline(never)]
pub fn debug_values(k: usize, a: &All) -> &dyn fmt::Debug {
    match k {
        0 => &a.raw,
        1 => &a.table,
        2 => &a.index,
        3 => &a.leverage,
        _ => &a.funding,
    }
}

#[inline(never)]
pub fn debug_index_ref<'a>(a: &'a &'a PositionIndex) -> &'a dyn fmt::Debug {
    a
}

fn main() {
    let all: [fn() -> &'static dyn Expected; 6] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5];
    for f in all {
        let e = std::hint::black_box(f)();
        println!("{}", format_args!("{}", Wrap(e)));
    }
    let a = All {
        raw: RawLeverage(NonZeroU32::MIN),
        table: MarginTableId(std::hint::black_box(NonZeroU32::MIN)),
        index: std::hint::black_box(PositionIndex::Isolated { asset: 3 }),
        leverage: std::hint::black_box(Leverage::Isolated { leverage: RawLeverage(NonZeroU32::MIN), raw_usd: Fx(4) }),
        funding: CumFunding { all_time: Fx(5), since_open: Fx(6), since_change: Fx(7) },
    };
    for k in 0..5 {
        println!("{:?}", std::hint::black_box(debug_values)(std::hint::black_box(k), &a));
    }
    let r = &a.index;
    println!("{:?}", std::hint::black_box(debug_index_ref)(&r));
}

struct Wrap(&'static dyn Expected);

impl fmt::Display for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
