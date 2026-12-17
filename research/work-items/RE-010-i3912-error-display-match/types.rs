#![allow(dead_code)]
use std::fmt::{self, Display};
macro_rules! scalar {
    ($n:ident,$ty:ty) => {
        #[repr(transparent)]
        pub struct $n($ty);
        impl Display for $n {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                Display::fmt(&self.0, f)
            }
        }
    };
}
scalar!(Scale, f64);
scalar!(Amount, f64);
pub struct Leverage(u32);
impl Display for Leverage {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.0 == 0 {
            Ok(())
        } else {
            Display::fmt(&self.0, f)
        }
    }
}
scalar!(Market, String);
pub struct Address([u8; 20]);
impl Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("0x")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
scalar!(Vault, Address);
pub struct Perp(u64);
impl Display for Perp {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Perp({})", self.0)
    }
}
pub enum Position {
    Cross,
    Isolated(Perp),
}
impl Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Cross => f.write_str("Cross"),
            Self::Isolated(t) => write!(f, "Isolated {{ asset: {t} }}"),
        }
    }
}
mod nested {
    include!("nested.rs");
}
macro_rules! nested {
    ($name:ident,$method:ident) => {
        pub struct $name(u8);
        impl Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(nested::$method(self.0).ok_or(fmt::Error)?)
            }
        }
    };
}
nested!(Borrow, borrow);
nested!(Cancel, cancel);
nested!(Outcome, outcome);
nested!(Event, event);
pub struct Pause(u8);
impl Display for Pause {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(if self.0 == 0 {
            "immediately after network upgrade"
        } else {
            "during extreme L1 congestion"
        })
    }
}
macro_rules! message {
    ($name:ident,$tag:expr,$n:expr,$ty:ty,$size:expr,$tag_prefix:expr) => {
        #[repr(C)]
        pub struct $name([$ty; $size]);
        impl Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                let mut row = vec![0u8; $n];
                row[..2].copy_from_slice(&($tag as u16).to_le_bytes());
                for w in self.0 {
                    row.extend(w.to_le_bytes());
                }
                let text = action_wire::error_display::render_record_with(&row, resolve)
                    .ok_or(fmt::Error)?;
                f.write_str(text.strip_prefix($tag_prefix).ok_or(fmt::Error)?)
            }
        }
    };
}
message!(
    Order,
    61,
    8,
    u64,
    4,
    "Error placing new order during modify: "
);
message!(Eth, 352, 16, u128, 6, "L1 eth api error: ");
message!(Timestamp, 160, 4, u32, 3, "Jailed until ");

// The writer corpus has a single backing allocation. These are fixture
// keys. Do not dereference an address from a record.
fn resolve(addr: u64, n: usize) -> Option<&'static [u8]> {
    let data = "Asset-Δ".as_bytes();
    (addr == 0x600000100 && n == data.len()).then_some(data)
}

fn array<const N: usize>(r: &[u8], at: usize) -> [u8; N] {
    r[at..at + N].try_into().unwrap()
}
fn word(r: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(array(r, at))
}
fn asset(r: &[u8], at: usize) -> &'static str {
    std::str::from_utf8(resolve(word(r, at), word(r, at + 8) as usize).unwrap()).unwrap()
}
fn position(r: &[u8], at: usize) -> Position {
    match u32::from_le_bytes(array(r, at)) {
        0 => Position::Cross,
        1 => Position::Isolated(Perp(word(r, at + 8))),
        _ => panic!("invalid position"),
    }
}
