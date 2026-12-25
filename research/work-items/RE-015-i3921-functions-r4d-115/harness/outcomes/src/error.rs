//! Refusal of an action or query: 0x70 bytes, 16-byte alignment, tags 0..=0x1a1 in a leading u16. Only the size, the niche and the named
//! tags are read from the node. The owning variants are stand-ins that keep the release a function of its own.
use std::any::Any;

#[repr(u16)]
pub enum Error {
    Payload([u128; 6]) = 0,
    Text(String) = 2,
    Texts(String, String) = 3,
    Boxed(Box<dyn Any>) = 0x3d,
    List(Vec<String>) = 0x40,
    Boxed2(Box<dyn Any>) = 0xf0,
    Lending(u8) = 0xf1,
    UnknownToken = 0xfa,
    UnknownOutcome = 0xfd,
    OpenOutcome = 0xff,
    Text2(String) = 0x100,
    Row0(String, Vec<u64>) = 0x110,
    Row1(String, Vec<u64>) = 0x111,
    Row2(String, Vec<u64>) = 0x112,
    Row3(String, Vec<u64>) = 0x113,
    Io(std::io::Error) = 0x130,
    Shared(Shared) = 0x133,
    Io2(String, std::io::Error) = 0x131,
    Lists(Vec<String>, String) = 0x132,
    NameTooLong = 0x158,
    Message(&'static str) = 0x191,
    Last = 0x1a1,
}

/// A part whose own release receives its address.
pub struct Shared(pub u64);
impl Drop for Shared {
    fn drop(&mut self) {
        release_shared(self)
    }
}
#[inline(never)]
fn release_shared(part: &mut Shared) {
    std::hint::black_box(part);
}
