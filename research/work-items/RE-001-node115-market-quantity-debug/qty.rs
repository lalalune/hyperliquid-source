use std::fmt::{self, Debug, Formatter};
trait Market {
    const NAME: &'static str;
}
#[derive(Debug)]
struct Spot;
#[derive(Debug)]
struct Perp;
impl Market for Spot {
    const NAME: &'static str = "Spot";
}
impl Market for Perp {
    const NAME: &'static str = "Perp";
}
struct Word(std::num::NonZeroU64);
impl fmt::Display for Word {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}
struct Px<M>(std::num::NonZeroU64, std::marker::PhantomData<M>);
impl<M: Market> Debug for Px<M> {
    #[inline(always)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let name = "Px";
        write!(f, "{}({}", name, Word(self.0))?;
        write!(f, ", {}", M::NAME)?;
        f.write_str(")")
    }
}
struct Sz<M>(u64, std::marker::PhantomData<M>);
impl<M: Market> Debug for Sz<M> {
    #[inline(always)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let name = "Sz";
        write!(f, "{}({}", name, self.0.to_owned())?;
        write!(f, ", {}", M::NAME)?;
        f.write_str(")")
    }
}
fn main() {
    macro_rules! retain {
        ($ty:ty) => {{
            std::hint::black_box(<$ty as Debug>::fmt as *const ());
            std::hint::black_box(<&$ty as Debug>::fmt as *const ());
        }};
    }
    retain!(Px<Perp>);
    retain!(Px<Spot>);
    retain!(Sz<Perp>);
    retain!(Sz<Spot>);
}
