//! Filler functions of known sizes, one set per build. They are never called: they only steer how rustc
//! distributes the modules of this crate over its codegen units.
/// Filler of a known size (one MIR statement per store): it only steers how rustc distributes the modules over the codegen units.
macro_rules! x10 { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
macro_rules! b1 { ($x:ident) => { *$x = 1; } }
macro_rules! b10 { ($x:ident) => { x10!(*$x = 1;) } }
macro_rules! b100 { ($x:ident) => { x10!(b10!($x);) } }
macro_rules! b1000 { ($x:ident) => { x10!(b100!($x);) } }
macro_rules! b10000 { ($x:ident) => { x10!(b1000!($x);) } }

#[cfg(feature = "p1")]
pub mod p1 {
    pub mod f0 { pub fn fill(x: &mut u8) { b10000!(x); b10000!(x); b10000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f1 { pub fn fill(x: &mut u8) { b10000!(x); b10000!(x); b10000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b100!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f2 { pub fn fill(x: &mut u8) { b1000!(x); b1000!(x); b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f3 { pub fn fill(x: &mut u8) { b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b10!(x); } }
    pub mod f4 { pub fn fill(x: &mut u8) { b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); } }
    pub mod f5 { pub fn fill(x: &mut u8) { b100!(x); b100!(x); b1!(x); } }
    pub mod f6 { pub fn fill(x: &mut u8) { b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
}

#[cfg(feature = "p2")]
pub mod p2 {
    pub mod f0 { pub fn fill(x: &mut u8) { b10000!(x); b10000!(x); b10000!(x); b10000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f1 { pub fn fill(x: &mut u8) { b10000!(x); b10000!(x); b10000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f2 { pub fn fill(x: &mut u8) { b10000!(x); b10000!(x); b10000!(x); b1000!(x); b1000!(x); b1000!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f3 { pub fn fill(x: &mut u8) { b10000!(x); b1000!(x); b1000!(x); b1000!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f4 { pub fn fill(x: &mut u8) { b1000!(x); b1000!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f5 { pub fn fill(x: &mut u8) { b1000!(x); b1000!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f6 { pub fn fill(x: &mut u8) { b1000!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f7 { pub fn fill(x: &mut u8) { b100!(x); b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
}

#[cfg(feature = "p3")]
pub mod p3 {
    pub mod f0 { pub fn fill(x: &mut u8) { b10000!(x); b10000!(x); b10000!(x); b10000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f1 { pub fn fill(x: &mut u8) { b10000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); } }
    pub mod f2 { pub fn fill(x: &mut u8) { b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b1000!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); } }
    pub mod f3 { pub fn fill(x: &mut u8) { b1000!(x); b1000!(x); b1000!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f4 { pub fn fill(x: &mut u8) { b1000!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b100!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
    pub mod f5 { pub fn fill(x: &mut u8) { b100!(x); b100!(x); b100!(x); b10!(x); b10!(x); b10!(x); b10!(x); b10!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); b1!(x); } }
}
