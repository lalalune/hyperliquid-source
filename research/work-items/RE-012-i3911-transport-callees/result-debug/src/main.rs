//! Compile only. `Debug` of the result that node #115 formats at 0x5a2ead0 (and its copy 0x2772da0).
//!
//! The `Ok` arm calls 0x50d8c60, which goes to the `Display` of `SocketAddrV4` or `SocketAddrV6`; the `Err` arm calls
//! 0x4e392f0, which goes to `anyhow::ErrorImpl::debug`. So the type is `Result<SocketAddr, anyhow::Error>`.
use std::{hint::black_box, net::SocketAddr};

#[inline(never)]
fn show(result: &Result<SocketAddr, anyhow::Error>) -> String {
    format!("{result:?}")
}

/// `fill` makes the codegen units of three modules so large that rustc does not join them: `<&Result<_, _> as Debug>`,
/// `<&SocketAddr as Debug>` and `<&anyhow::Error as Debug>` then lie in a unit each. In one unit the last two are inlined
/// into the first; #115 calls them.
struct M<const N: usize>;

impl<const N: usize> std::fmt::Debug for M<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("M")
    }
}

fn debug<T: std::fmt::Debug>() {
    black_box(<T as std::fmt::Debug>::fmt as *const ());
}

fn fill<const N: usize>() {
    debug::<&Result<M<N>, M<N>>>();
    debug::<&[SocketAddr; N]>();
    debug::<&[anyhow::Error; N]>();
}

macro_rules! ones {
    ($a:literal: $($b:literal)*) => { $(fill::<{ $a * 10 + $b }>();)* };
}
macro_rules! tens {
    ($($a:literal)*) => { $(ones!($a: 0 1 2 3 4 5 6 7 8 9);)* };
}

fn main() {
    tens!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29);
    let ok = Ok(SocketAddr::from(([127, 0, 0, 1], 1)));
    let err = Err(anyhow::Error::msg("no address"));
    black_box((show(black_box(&ok)), show(black_box(&err))));
}
