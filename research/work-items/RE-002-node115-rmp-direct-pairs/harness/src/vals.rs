//! Keys and values of the maps: numbers, text and records of numbers.
pub mod k {
    use serde::Serialize;
    #[derive(Serialize, Default, Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct K8(pub u64);
    #[derive(Serialize, Default, Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct K16(pub u64, pub u64);
    #[derive(Serialize, Default, Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct K32(pub [u8; 32]);
}
pub mod w {
    use serde::Serialize;
    macro_rules! record { ($($n:ident: $($f:ident)*;)*) => { $(#[derive(Serialize, Default, Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct $n { $(pub $f: u64),* })* } }
    record! { W4: a b c d; W10: a b c d e f g h i j; }
    #[derive(Serialize, Default, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct S18 { pub name: String, pub a: u64, pub b: u64, pub c: u64, pub d: u64, pub e: u64, pub f: u64, pub g: u64, pub h: u64, pub i: u64, pub j: u64, pub k: u64, pub l: u64, pub m: u64, pub n: u64, pub o: u64 }
    pub type Bs = Box<str>;
}
