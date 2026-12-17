//! RE-012 node-runtime-p01 probes for node #115. One module per probe; codegen-units = 256 keeps each
//! module in its own codegen unit. Types are layout stand-ins unless a probe says otherwise.
#![allow(dead_code)]

/// 0x2c8eb50 / 0x562a3a0: unwind glue of the guard that `<[Vec<T>; N] as Clone>::clone` keeps while
/// it clones element by element. T is a 16-byte, 8-aligned Copy value; N = 3 as in caller 0x2ceb900.
pub mod g94 {
    #[derive(Clone)]
    pub struct S { pub a: [Vec<[u64; 2]>; 3], pub b: u8 }
    #[inline(never)]
    pub fn clone_s(s: &S) -> S { s.clone() }
}
