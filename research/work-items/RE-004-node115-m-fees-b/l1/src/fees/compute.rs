//! Owning form of the #115 fee distribution conversion at 0x46a6860.
//! Rust layout is compiler-specific. Only initialized payloads are observable.

pub type Address = [u8; 20];

#[derive(Debug, PartialEq, Eq)]
pub struct Amount(pub u64);
#[derive(Debug, PartialEq, Eq)]
pub struct Scaled(pub u64);

pub struct Share {
    pub numerator: u64,
    pub recipient: Address,
}

pub struct Primary<T> {
    pub total: T,
    pub recipient: Address,
}

pub struct Secondary<T> {
    pub rows: Vec<Share>,
    pub total: T,
    pub recipient: Address,
}

pub struct Distribution<T> {
    pub gross: T,
    pub rebate: T,
    pub primary: Option<Primary<T>>,
    pub secondary: Option<Secondary<T>>,
    pub protocol: T,
}

/// Overflow panics even with implicit checks disabled.
pub fn scale_x100(row: Distribution<Amount>) -> Distribution<Scaled> {
    let Distribution {
        primary,
        secondary,
        gross,
        rebate,
        protocol,
    } = row;
    fn scale(amount: Amount) -> Scaled {
        Scaled(amount.0.checked_mul(100).unwrap())
    }
    Distribution {
        gross: scale(gross),
        rebate: scale(rebate),
        primary: primary.map(|s| Primary {
            total: scale(s.total),
            recipient: s.recipient,
        }),
        secondary: secondary.map(|s| Secondary {
            rows: s.rows,
            total: scale(s.total),
            recipient: s.recipient,
        }),
        protocol: scale(protocol),
    }
}

fn main() {
    std::hint::black_box(scale_x100 as fn(Distribution<Amount>) -> Distribution<Scaled>);
}