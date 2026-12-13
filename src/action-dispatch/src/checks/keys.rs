//! The 30 addresses enumerated by 0x4200a50, in the order consumed
//! at 0x420073d. The private addresses place 0x0813 before 0x0801.
#![forbid(unsafe_code)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct User(pub [u8; 20]);

const fn low(value: u16) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[18] = (value >> 8) as u8;
    bytes[19] = value as u8;
    bytes
}
macro_rules! known {
    ($($index:literal $name:ident => $bytes:expr,)+) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u8)]
        pub enum Known { $($name = $index,)+ }
        impl Known {
            #[inline(always)]
            pub fn at(index: usize) -> Self {
                match index {
                    $($index => Self::$name,)+
                    _ => unreachable!("fixed address index"),
                }
            }
        }
        #[inline(never)]
        pub fn address(kind: Known) -> User {
            let bytes = match kind { $(Known::$name => const { $bytes },)+ };
            User(bytes)
        }
    };
}

known! {
    0 Repeat22 => [0x22; 20],
    1 RepeatFF => [0xff; 20],
    2 RepeatEE => [0xee; 20],
    3 LowDEAD => low(0xdead),
    4 RepeatDD => [0xdd; 20],
    5 RepeatFE => [0xfe; 20],
    6 Low0800 => low(0x0800),
    7 Low0813 => low(0x0813),
    8 Low0801 => low(0x0801),
    9 Low0802 => low(0x0802),
    10 Low0803 => low(0x0803),
    11 Low0804 => low(0x0804),
    12 Low0805 => low(0x0805),
    13 Low0806 => low(0x0806),
    14 Low0807 => low(0x0807),
    15 Low0808 => low(0x0808),
    16 Low0809 => low(0x0809),
    17 Low080A => low(0x080a),
    18 Low080B => low(0x080b),
    19 Low080C => low(0x080c),
    20 Low080D => low(0x080d),
    21 Low080E => low(0x080e),
    22 Low080F => low(0x080f),
    23 Low0810 => low(0x0810),
    24 Low0811 => low(0x0811),
    25 Low0812 => low(0x0812),
    26 Low0814 => low(0x0814),
    27 Repeat33 => [0x33; 20],
    28 Repeat55 => [0x55; 20],
    29 RepeatBB => [0xbb; 20],
}
