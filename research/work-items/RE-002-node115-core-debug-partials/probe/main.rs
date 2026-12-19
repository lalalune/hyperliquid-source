// Compiled by build.sh, never run. Each `<&T as Debug>::fmt` instance below is compared with a node #115 FDE.
// The enums reproduce the observed variant names, tag encodings and payload offsets; the payload types are
// stand-ins whose name carries the node address of the field formatter the node calls.
#![allow(non_camel_case_types, dead_code)]
use std::fmt;
use std::hint::black_box;
use std::net::SocketAddr;

macro_rules! standin {
    ($n:ident) => { standin!($n, ()); };
    ($n:ident, $head:ty) => {
        #[repr(C)]
        pub struct $n(pub u64, pub u64, pub u64, pub $head);
        impl fmt::Debug for $n {
            // Large and always inlined, so that `<&$n as Debug>::fmt` stays a separate function, called
            // directly with a pointer to the stored reference, as at the node call sites.
            #[inline(always)]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($n)).field("a", &self.0).field("b", &self.1).field("c", &self.2)
                    .field("d", &(self.0 ^ self.1)).field("e", &(self.1 ^ self.2)).finish()
            }
        }
    };
}
standin!(n115_241f6f0);
// Its niche is a u32-sized value with the valid range 0..=1 at +0 (an Option<u32> tag here).
#[repr(C)]
pub struct n115_2d47f50(pub Option<u32>, pub u64, pub u64, pub u64);
impl fmt::Debug for n115_2d47f50 {
    #[inline(always)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("n115_2d47f50").field("a", &self.1).field("b", &self.2).field("c", &self.3)
            .field("d", &(self.1 ^ self.2)).field("e", &(self.2 ^ self.3)).finish()
    }
}
standin!(n115_26a1110);
standin!(n115_2c7c7e0);

// 0x1584de0: InvalidIndex in the String capacity niche, payload u64 at +8; the node calls <&u64 as Debug>::fmt
// (0x15eac20) and <&String as Debug>::fmt (0x1500860), so the real field types are used.
#[derive(Debug)]
pub enum E1584de0 { InvalidIndex(u64), InvalidWord(String) }

// 0x241f7d0, 0x241fd30: Static is niche value 2 of the u32 at +0, payload at +8; Trailing at +0.
#[derive(Debug)]
pub enum E241f7d0 { Static(n115_241f6f0), Trailing(n115_2d47f50) }

// 0x2d48d20, 0x2d49140: u32 tag at +0, 0 = Pct, 1 = Px, payloads at +8.
#[derive(Debug)]
pub enum E2d48d20 { Pct(n115_2c7c7e0), Px(n115_26a1110) }

#[inline(never)]
pub fn show<T: fmt::Debug>(x: &T) -> String { format!("{:?}", black_box(x)) }

// 0x294a7e0: core's own <AddrParseError as Debug>::fmt, instantiated through the unwrap error vtable.
#[inline(never)]
pub fn sock(s: &str) -> SocketAddr { s.parse().unwrap() }

fn main() {
    let a = black_box(E1584de0::InvalidIndex(3));
    let b = black_box(E241f7d0::Static(n115_241f6f0(1, 2, 3, ())));
    let c = black_box(E2d48d20::Px(n115_26a1110(1, 2, 3, ())));
    let args: Vec<String> = std::env::args().collect();
    println!("{} {} {} {}", show(&a), show(&b), show(&c), sock(&args[0]));
}
