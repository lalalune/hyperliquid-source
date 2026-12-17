use std::fmt::{Display, Formatter, Result};
macro_rules! fmt_ref {
    ($name:ident,$t:ty) => {
        #[no_mangle]
        pub fn $name(x: &&$t, f: &mut Formatter) -> Result {
            Display::fmt(x, f)
        }
    };
}
macro_rules! wrap {
    ($name:ident,$t:ident,$inner:ty) => {
        pub struct $t($inner);
        impl Display for $t {
            fn fmt(&self, f: &mut Formatter) -> Result {
                write!(f, "{}", self.0)
            }
        }
        #[no_mangle]
        pub fn $name(x: &&$t, f: &mut Formatter) -> Result {
            write!(f, "{}", x.0)
        }
    };
}
wrap!(rate, Rate, f64);
wrap!(count, Count, u32);
wrap!(quantity, Quantity, u64);
pub struct Cancel(u8);
impl Display for Cancel {
    fn fmt(&self, f: &mut Formatter) -> Result {
        if self.0 == 1 {
            f.write_str("Order not eligible for fast cancel.")
        } else {
            f.write_str("Order was never placed, already canceled, or filled.")
        }
    }
}
fmt_ref!(cancel, Cancel);
fmt_ref!(scale, f64);
wrap!(address, Address, inner::Account);
pub struct Vault(primitive_types::H160);
impl Display for Vault {
    fn fmt(&self, f: &mut Formatter) -> Result {
        write!(f, "{:?}", self.0)
    }
}
#[no_mangle]
pub fn vault(x: &&Vault, f: &mut Formatter) -> Result {
    write!(f, "{:?}", x.0)
}
struct Label<T>(T);
impl<T: Display> Display for Label<T> {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter) -> Result {
        Display::fmt(&self.0, f)
    }
}
wrap!(market, Market, Label<String>);
struct Digits<T>(T);
impl<T: Display + PartialEq + Default> Display for Digits<T> {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter) -> Result {
        if self.0 == T::default() {
            Ok(())
        } else {
            Display::fmt(&self.0, f)
        }
    }
}
wrap!(leverage, Leverage, Digits<u32>);
pub struct Borrow(inner::Lending);
impl Display for Borrow {
    fn fmt(&self, f: &mut Formatter) -> Result {
        if self.0 .0 == 12 {
            f.write_str("Internal error")
        } else {
            Display::fmt(&self.0, f)
        }
    }
}
fmt_ref!(borrow, Borrow);
fmt_ref!(stamp, chrono::NaiveDateTime);
#[allow(dead_code)]
fn main() {}
pub enum Status {
    Upgrade,
    Congestion,
}
impl Display for Status {
    fn fmt(&self, f: &mut Formatter) -> Result {
        match self {
            Self::Congestion => write!(f, "during extreme L1 congestion"),
            Self::Upgrade => write!(f, "immediately after network upgrade"),
        }
    }
}
fmt_ref!(pause, Status);
