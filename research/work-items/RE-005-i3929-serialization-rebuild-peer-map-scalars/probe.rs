//! Node #115 encoders of the peer rows of GossipRpcResponse: 0x5826f50 and 0x58272e0 (deque), 0x52014f0 (map).
//! Row layout and field order come from RE-005-node115-bincode-fork-codec/peer-response-writers; field names are placeholders.
use size_model::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub mod word {
    use super::*;
    /// Independently authored unsigned32 codec, qualified against 0x5821f30.
    #[repr(C)]
    pub struct Word(pub u32);
    impl Encode for Word {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            let value = self.0;
            let w = e.writer();
            if value < 251 { w.write(&[value as u8]) }
            else if value <= u16::MAX as u32 {
                w.write(&[251])?;
                w.write(&(value as u16).to_le_bytes())
            } else {
                w.write(&[252])?;
                w.write(&value.to_le_bytes())
            }
        }
    }
    /// Other callers, so that the address of the number stays an argument.
    #[inline(never)]
    pub fn one<E: Encoder>(e: &mut E) -> Res {
        Word(1).encode(e)
    }
}

/// The address has its own module. Its write is compiled in another codegen unit than the flag write, so the overflow
/// checks of the size counter name two copies of one source location, as in the target.
pub mod ip {
    use super::{word::Word, *};
    #[repr(C)]
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct Ip(pub [u8; 4]);
    impl Encode for Ip {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            Word(0).encode(e)?;
            e.writer().write(&self.0)?;
            Ok(())
        }
    }
    #[inline(never)]
    pub fn single<E: Encoder>(x: &Ip, e: &mut E) -> Res {
        x.encode(e)
    }
}

pub mod rows {
    use super::{ip::Ip, *};
    #[repr(C)]
    pub struct Peer {
        pub ip: Ip,
        pub count: u64,
        pub flag: bool,
    }
    impl Encode for Peer {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.ip.encode(e)?;
            (self.flag as u8).encode(e)?;
            varint_usize(e.writer(), self.count as usize)?;
            Ok(())
        }
    }
    #[repr(C)]
    pub struct Info {
        pub count: u64,
        pub flag: bool,
    }
    impl Encode for Info {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            (self.flag as u8).encode(e)?;
            varint_usize(e.writer(), self.count as usize)?;
            Ok(())
        }
    }
    /// Negative control: forwards the result of the last field.
    #[repr(C)]
    pub struct ForwardInfo(pub Info);
    impl Encode for ForwardInfo {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            (self.0.flag as u8).encode(e)?;
            varint_usize(e.writer(), self.0.count as usize)
        }
    }
}

pub mod entry {
    use super::{ip::Ip, rows::*, *};
    /// Context only, like `vec_deque`: the same source gives 0x5826f50, which another packet registers.
    /// `take_while` with a true predicate changes nothing at run time. It only orders the slice cursors as in the target; it is
    /// not recovered source.
    #[no_mangle]
    #[inline(never)]
    pub fn size_deque(x: &VecDeque<Peer>, e: &mut Sizer) -> Res {
        length(e, x.len())?;
        for peer in x.iter().take_while(|_| true) {
            peer.encode(e)?;
        }
        Ok(())
    }
    /// Context only: the same source gives 0x58272e0, which another packet registers. Without it the units are grouped differently.
    #[no_mangle]
    #[inline(never)]
    pub fn vec_deque(x: &VecDeque<Peer>, e: &mut Buffer) -> Res {
        length(e, x.len())?;
        for peer in x.iter().take_while(|_| true) {
            peer.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn size_map(x: &BTreeMap<Ip, Info>, e: &mut Sizer) -> Res {
        length(e, x.len())?;
        for (ip, info) in x {
            ip.encode(e)?;
            info.encode(e)?;
        }
        Ok(())
    }
    /// Complete VecWriter target 0x5200490; model.rs preserves the pre-copy length.
    #[no_mangle]
    #[inline(never)]
    pub fn vec_map(x: &BTreeMap<Ip, Info>, e: &mut Buffer) -> Res {
        length(e, x.len())?;
        for (ip, info) in x {
            ip.encode(e)?;
            info.encode(e)?;
        }
        Ok(())
    }

    // Negative controls.
    #[no_mangle]
    #[inline(never)]
    pub fn neg_size_deque_plain(x: &VecDeque<Peer>, e: &mut Sizer) -> Res {
        length(e, x.len())?;
        for peer in x {
            peer.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn neg_vec_deque_plain(x: &VecDeque<Peer>, e: &mut Buffer) -> Res {
        length(e, x.len())?;
        for peer in x {
            peer.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn neg_size_map_forward(x: &BTreeMap<Ip, ForwardInfo>, e: &mut Sizer) -> Res {
        length(e, x.len())?;
        for (ip, info) in x {
            ip.encode(e)?;
            info.encode(e)?;
        }
        Ok(())
    }
}

/// Vectors of other element types, as in any larger program.
#[inline(never)]
fn grow<T>(v: &mut Vec<T>, n: usize) {
    v.reserve(n)
}

#[no_mangle]
#[inline(never)]
pub fn arbitrary_word(x: &word::Word, e: &mut Buffer) -> Res { x.encode(e) }
#[no_mangle]
#[inline(never)]
pub fn arbitrary_size_word(x: &word::Word, e: &mut Sizer) -> Res { x.encode(e) }
fn main() {
    use entry::*;
    for function in [
        arbitrary_word as *const (),
        arbitrary_size_word as *const (),
        size_deque as *const (),
        vec_deque as *const (),
        size_map as *const (),
        vec_map as *const (),
        neg_size_deque_plain as *const (),
        neg_vec_deque_plain as *const (),
        neg_size_map_forward as *const (),
        word::one::<Sizer> as *const (),
        word::one::<Buffer> as *const (),
        ip::single::<Sizer> as *const (),
        ip::single::<Buffer> as *const (),
        grow::<u64> as *const (),
        grow::<[u8; 3]> as *const (),
    ] {
        black_box(function);
    }
}
