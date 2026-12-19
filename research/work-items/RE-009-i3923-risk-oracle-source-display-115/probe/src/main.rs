//! Display for the risk price source {Oracle, Reference} (node 115 0x35c2d20).
//! Each arm is a write! of one literal, so Formatter::write_fmt inlines to a tail call of the
//! writer's write_str. f.write_str(match ..) gives a 44-byte branchless body instead.
use std::fmt;
use std::hint::black_box;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Source {
    Oracle = 0,
    Reference = 1,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Oracle => write!(f, "oracle"),
            Source::Reference => write!(f, "reference"),
        }
    }
}

fn main() {
    let s = if black_box(true) { Source::Reference } else { Source::Oracle };
    println!("{}", black_box(s));
}
