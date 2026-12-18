#![allow(dead_code)]
use std::fmt::{self, Debug, Formatter};
#[derive(Debug)]
struct Decibps(u64);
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
mod thresholds {
    use super::*;
    #[derive(Debug)]
    pub(super) enum SpotLimit {
        Pct(Decibps),
        Px(Px<Spot>),
    }
    #[derive(Debug)]
    pub(super) enum PerpLimit {
        Pct(Decibps),
        Px(Px<Perp>),
    }
}
fn main() {
    std::hint::black_box(<&orders::SpotOrder as Debug>::fmt as *const ());
    std::hint::black_box(<&orders::PerpOrder as Debug>::fmt as *const ());
    std::hint::black_box(<&Sz<Spot> as Debug>::fmt as *const ());
    std::hint::black_box(<&Sz<Perp> as Debug>::fmt as *const ());
    std::hint::black_box(<&Px<Spot> as Debug>::fmt as *const ());
    std::hint::black_box(<&Px<Perp> as Debug>::fmt as *const ());
    std::hint::black_box(<&thresholds::SpotLimit as Debug>::fmt as *const ());
    std::hint::black_box(<&thresholds::PerpLimit as Debug>::fmt as *const ());
}
mod payload {
    use super::*;
    #[derive(Debug)]
    struct Core<M>(
        Option<std::num::NonZeroU64>,
        [u64; 22],
        std::marker::PhantomData<M>,
    );
    #[derive(Debug)]
    #[repr(u64)]
    enum Kind {
        First,
        Second,
    }
    #[derive(Debug)]
    struct Large<M>(Kind, [u64; 22], std::marker::PhantomData<M>);
    #[derive(Debug)]
    #[repr(C)]
    pub(super) struct TriggerOrder<M> {
        core: Core<M>,
        trigger: [u64; 2],
    }
    #[derive(Debug)]
    pub(super) struct TrailingStopOrder<M: Market, L> {
        activation_px: Px<M>,
        best_px: Px<M>,
        core: Large<M>,
        retracement: L,
    }
}
mod orders {
    use super::*;
    use payload::*;
    #[derive(Debug)]
    pub(super) enum SpotOrder {
        Static(TriggerOrder<Spot>),
        Trailing(TrailingStopOrder<Spot, thresholds::SpotLimit>),
    }
    #[derive(Debug)]
    pub(super) enum PerpOrder {
        Static(TriggerOrder<Perp>),
        Trailing(TrailingStopOrder<Perp, thresholds::PerpLimit>),
    }
}
