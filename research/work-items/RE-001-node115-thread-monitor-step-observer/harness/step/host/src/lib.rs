//! Stands for the description of the machine. Only the byte at 0x48 and the cell at 0x50 are known. MIT.
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Name {
    N0, N1, N2, N3, N4, N5, N6, N7, N8, N9, N10, N11,
    N12, N13, N14, N15, N16, N17, N18, N19, N20, N21, N22, N23,
    N24, N25, N26, N27, N28, N29, N30, N31, N32, N33, N34, N35,
}

pub struct Host {
    pub texts: [String; 3],
    pub name: Name,
}

/// Not a model: any value that the compiler cannot see through.
#[inline(never)]
fn describe() -> Host {
    let n = std::env::args().count();
    Host { texts: std::array::from_fn(|_| "a".repeat(n)), name: if n > 3 { Name::N10 } else { Name::N11 } }
}

pub static HOST: LazyLock<Host> = LazyLock::new(describe);

pub fn name() -> Name {
    HOST.name
}
