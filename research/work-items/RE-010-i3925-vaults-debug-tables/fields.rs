#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::fmt;
use std::hint::black_box;

static KIND: &str = "Perp";

macro_rules! amount {
    ($ty:ident, $int:ty) => {
        struct $ty($int);

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let name = stringify!($ty);
                write!(f, "{}({}", name, { self.0 })?;
                write!(f, ", {}", KIND)?;
                write!(f, ")")
            }
        }
    };
}
amount!(Ntl, u64);
amount!(Ntli, i64);

#[derive(Debug)]
struct Ownership {
    fraction: f64,
    basis: Ntl,
}

#[derive(Debug)]
struct Time(inner::Time);

mod inner {
    #[derive(Debug)]
    pub struct Time(pub chrono::NaiveDateTime);
}

#[derive(Debug)]
struct UserState {
    ownership: Ownership,
    net_ledger_change: Ntli,
    vault_entry_time: Time,
    last_deposit_time: Time,
}

fn main() {
    use fmt::Debug;
    black_box(<f64 as fmt::Display>::fmt as fn(&f64, &mut fmt::Formatter<'_>) -> fmt::Result);
    black_box(<f64 as fmt::LowerExp>::fmt as fn(&f64, &mut fmt::Formatter<'_>) -> fmt::Result);
    black_box(<f64 as fmt::UpperExp>::fmt as fn(&f64, &mut fmt::Formatter<'_>) -> fmt::Result);
    black_box(<&'static &'static UserState as Debug>::fmt as fn(&&'static &'static UserState, &mut fmt::Formatter<'_>) -> fmt::Result);
    black_box(<Ownership as Debug>::fmt as fn(&Ownership, &mut fmt::Formatter<'_>) -> fmt::Result);
    black_box(<Ntl as Debug>::fmt as fn(&Ntl, &mut fmt::Formatter<'_>) -> fmt::Result);
    black_box(<Ntli as Debug>::fmt as fn(&Ntli, &mut fmt::Formatter<'_>) -> fmt::Result);
}
