//! Restart spawn failure labels carried to the formatter by 0x5cf2b50.
//! Diagnostic strings are the observed Tokio interface, not inferred code.
use std::fmt;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum ContextError {
    Missing,
    Destroyed,
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Destroyed => f.write_str("The Tokio context thread-local variable has been destroyed."),
            Self::Missing => f.write_str("there is no reactor running, must be called from the context of a Tokio 1.x runtime"),
        }
    }
}

/// After any first-use registration, with a valid shared runtime handle
/// whenever the handle tag is populated. Outside normal borrow counts the
/// native path fails before it can report a missing runtime.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    Error(u8),
    BorrowFailure,
    Ready {
        owner_offset: usize,
        dispatch_offset: usize,
    },
}

pub fn lookup(state: u8, borrows: u64, handle: u64) -> Lookup {
    if state == 2 {
        return Lookup::Error(ContextError::Destroyed as u8);
    }
    if borrows >= i64::MAX as u64 {
        return Lookup::BorrowFailure;
    }
    match handle {
        2 => Lookup::Error(ContextError::Missing as u8),
        0 => Lookup::Ready {
            owner_offset: 528,
            dispatch_offset: 568,
        },
        1 => Lookup::Ready {
            owner_offset: 544,
            dispatch_offset: 504,
        },
        _ => unreachable!("invalid handle discriminant"),
    }
}

fn main() {
    std::hint::black_box(<ContextError as fmt::Display>::fmt as *const ());
    for error in [ContextError::Missing, ContextError::Destroyed] {
        println!("{}", error);
    }
    for state in 0..=2 {
        for borrows in [0, i64::MAX as u64 - 1, i64::MAX as u64, u64::MAX] {
            for handle in 0..=2 {
                println!(
                    "{state} {borrows} {handle} {:?}",
                    lookup(state, borrows, handle)
                );
            }
        }
    }
}
