//! Consensus values that the race returns: the error enum has the shape shown by its drop glue
//! 0x59539d0 (46 variants, text only in 0x10, 0x13 and 0x20) and the size of 0x48 bytes that the
//! poll 0x5862980 copies. `Committed` is a 0x1b0-byte stand-in with its own drop.
/// Straight-line filler that only gives weight to a codegen unit.
#[macro_export]
macro_rules! filler {
    (@body) => {
        let mut x = std::hint::black_box(1u64);
        $crate::filler!(@ x a a a a a a a a);
        std::hint::black_box(x);
    };
    (@ $x:ident $($a:ident)*) => { $( $crate::filler!(@@ $x $a a a a a a a a a a a a a a a a); )* };
    (@@ $x:ident $b:ident $($a:ident)*) => { $( $crate::filler!(@@@ $x $a); )* };
    (@@@ $x:ident $a:ident) => {
        $x = std::hint::black_box($x ^ 1); $x = std::hint::black_box($x ^ 2); $x = std::hint::black_box($x ^ 3); $x = std::hint::black_box($x ^ 4);
        $x = std::hint::black_box($x ^ 5); $x = std::hint::black_box($x ^ 6); $x = std::hint::black_box($x ^ 7); $x = std::hint::black_box($x ^ 8);
    };
}

#[allow(dead_code)]
pub enum QcError {
    V00,
    V01 { hash: [u8; 32], a: u64, b: u64, c: u64, d: u64 },
    V02(u8),
    V03,
    V04,
    V05,
    V06,
    V07,
    V08,
    V09,
    V0a,
    V0b,
    V0c,
    V0d,
    V0e,
    V0f,
    BadSigner(String, String),
    V11,
    V12,
    BadA(String),
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V1a,
    V1b,
    V1c,
    V1d,
    V1e,
    V1f,
    BadB { msg: String, n: u32 },
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V2a,
    V2b,
    V2c,
    V2d,
}

pub struct Committed {
    pub parts: Vec<String>,
    pub rest: [u64; 51],
}

impl Drop for Committed {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(self.rest[0]) == 3 {
            panic!("{}", self.rest[1]);
        }
    }
}

/// A check that owns an error for a while, like the caller 0x595fd20 of the error's drop glue.
#[inline(never)]
fn check(make: fn() -> QcError, seen: fn(&QcError) -> bool) -> Result<(), QcError> {
    let error = make();
    if seen(&error) { Err(error) } else { Ok(()) }
}

#[inline(never)]
pub fn users() {
    std::hint::black_box(check as fn(_, _) -> _);
}
