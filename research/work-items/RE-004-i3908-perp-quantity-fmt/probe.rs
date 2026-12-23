use std::fmt::{self, Debug, Formatter};
use std::hint::black_box;

trait Market {
    const NAME: &'static str;
}
struct Perp;
impl Market for Perp {
    const NAME: &'static str = "Perp";
}

macro_rules! quantity {
    ($ty:ident, $word:ty) => {
        struct $ty<M>($word, std::marker::PhantomData<M>);
        impl<M: Market> Debug for $ty<M> {
            #[inline(always)]
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                let name = stringify!($ty);
                write!(f, "{}({}", name, self.0.to_owned())?;
                write!(f, ", {}", M::NAME)?;
                f.write_str(")")
            }
        }
    };
}
quantity!(Ntl, u64);
quantity!(Ntli, i64);
quantity!(Szi, i64);
fn main() {
    black_box(<&Ntl<Perp> as Debug>::fmt as *const ());
    black_box(<&Ntli<Perp> as Debug>::fmt as *const ());
    black_box(<Szi<Perp> as Debug>::fmt as *const ());
}
