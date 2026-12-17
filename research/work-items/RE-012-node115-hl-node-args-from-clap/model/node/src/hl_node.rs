use std::hint::black_box;
use clap::{ArgMatches, StructOptInternal};

pub enum Command {
    A(u64, u64),
    B([u64; 14]),
    C, D, E, F, G, H, I, J, K, L, M, N, O, P,
}

impl StructOptInternal for Command {
    #[inline(never)]
    fn from_subcommand<'b>(sub: (&'b str, Option<&'b ArgMatches>)) -> Option<Self> {
        match black_box(sub.0.len()) {
            0 => None,
            1 => Some(Command::A(black_box(1), 2)),
            2 => Some(Command::B(black_box([3; 14]))),
            _ => Some(Command::C),
        }
    }
}

