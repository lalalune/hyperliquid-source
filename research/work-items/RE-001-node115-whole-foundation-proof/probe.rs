#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited;
use limited::LimitedDisplay;
use std::fmt::{self, Debug, Formatter};

pub struct UsdcNtli(pub i64);
impl Debug for UsdcNtli {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let name = "UsdcNtli";
        let value = self.0;
        write!(f, "{}({}", name, value)?;
        write!(f, ", {}", "Perp" as &str)?;
        f.write_str(")")
    }
}

// Exercise distinct Debug callbacks. Only the outer adapter is generic evidence.
#[inline(never)]
fn bounded<T: Debug>(x: &T) -> String {
    format!("{:?}", LimitedDisplay(x))
}

fn main() {
    use std::hint::black_box as opaque;
    opaque(bounded(&opaque(std::time::Duration::from_nanos(123))));
    opaque(bounded(&opaque((1u32, 2u64))));
    opaque(bounded(&opaque(Some(1i64))));
    opaque(bounded(&opaque(Err::<u16, u32>(5))));
    opaque(bounded(&opaque(Ntli(-1))));
    opaque(bounded(&opaque(Ntl(1))));
    opaque(bounded(&opaque(UsdcNtli(123))));
    opaque(bounded(&opaque([1i32, 2, 3])));
}

// Diagnostic representation only. The primitive is selected by the number formatter.
macro_rules! perp_debug {
    ($ty:ident, $word:ty) => {
        struct $ty($word);

        impl Debug for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                let name = stringify!($ty);
                write!(f, "{}({}", name, self.0.to_owned())?;
                write!(f, ", {}", "Perp" as &str)?;
                f.write_str(")")
            }
        }
    };
}
perp_debug!(Ntli, i64);
perp_debug!(Ntl, u64);
