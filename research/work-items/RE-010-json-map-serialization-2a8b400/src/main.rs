// Inferred pretty JSON serializer. Only target::serialize is compared.
#[cfg(test)]
#[path = "../tests/fixtures.rs"]
mod fixtures;
#[cfg(test)]
mod tests;

use std::num::NonZeroUsize;
type Status = Result<(), NonZeroUsize>;

#[repr(C)]
pub struct Serializer<'a> {
    out: &'a mut Vec<u8>,
    indent: &'a [u8],
    depth: usize,
    has_value: bool,
}

#[repr(C)]
pub struct Map<'s, 'a> {
    tag: u8,
    state: u8,
    ser: &'s mut Serializer<'a>,
}

#[repr(u64)]
pub enum Code {
    Message(usize, usize),
    Invalid = 10,
}

// Byte spans between observed arguments are opaque. Their ends do not
// establish the sizes of the original field types.
#[repr(C)]
pub struct Exchange {
    ctx: [u8; 0x80],
    scl: [u8; 0x5f0],
    blp: [u8; 0x150],
    cls: [u8; 0x18],
    ftr: [u8; 0x190],
    ust: [u8; 0x48],
    uac: [u8; 0x48],
    ua_r: [u8; 0x20],
    vlt: [u8; 0x20],
    msc: [u8; 0x40],
    ctr: [u8; 0x100],
    qus: [u8; 0x18],
    pmu: u64,
    pdl: u8,
    hcm: u8,
    chn: u8,
    aux: u8,
}

// Outlined writer boundaries. Only the test build supplies recording bodies.
pub mod writers {
    use super::*;

    macro_rules! writer {
        ($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty, $ok:expr) => {
            #[inline(never)]
            #[no_mangle]
            pub fn $name($($arg: $ty),*) -> $ret {
                #[cfg(test)]
                { fixtures::$name($($arg),*) }
                #[cfg(not(test))]
                {
                    let _ = ($($arg,)*);
                    $ok
                }
            }
        }
    }
    writer!(key(m: &mut Map, name: &str) -> (), ());
    writer!(ctx(v: &[u8; 0x80], s: &mut Serializer) -> Status, Ok(()));
    writer!(cls(s: &mut Serializer, v: &[u8; 0x18]) -> Status, Ok(()));
    writer!(scl(v: &[u8; 0x5f0], s: &mut Serializer) -> Status, Ok(()));
    writer!(ftr(v: &[u8; 0x190], s: &mut Serializer) -> Status, Ok(()));
    writer!(ust(m: &mut Map, v: &[u8; 0x48]) -> Status, Ok(()));
    writer!(chn(m: &mut Map, v: &u8) -> Status, Ok(()));
    writer!(pdl(m: &mut Map, name: &str, v: &u8) -> Status, Ok(()));
    writer!(ua_r(m: &mut Map, v: &[u8; 0x20]) -> Status, Ok(()));
    writer!(blp(m: &mut Map, v: &[u8; 0x150]) -> Status, Ok(()));
    writer!(qus(m: &mut Map, v: &[u8; 0x18]) -> Status, Ok(()));
    writer!(ctr(m: &mut Map, v: &[u8; 0x100]) -> Status, Ok(()));
    writer!(uac(m: &mut Map, v: &[u8; 0x48]) -> Status, Ok(()));
    writer!(vlt(m: &mut Map, v: &[u8; 0x20]) -> Status, Ok(()));
    writer!(hcm(m: &mut Map, v: &u8) -> Status, Ok(()));
    writer!(pmu(m: &mut Map, v: &u64) -> Status, Ok(()));
    writer!(msc(m: &mut Map, v: &[u8; 0x40]) -> Status, Ok(()));
    writer!(aux(m: &mut Map, v: &u8) -> Status, Ok(()));
    writer!(finish(m: &mut Map) -> (), ());
}

#[cfg(not(test))]
extern "Rust" {
    fn add_overflow(loc: &Location) -> !;
    #[cold]
    fn invalid_state(msg: &str, loc: &Location) -> !;
    #[cold]
    fn syntax(code: Code, line: usize, column: usize) -> NonZeroUsize;
}
#[cfg(test)]
use fixtures::{add_overflow, invalid_state, syntax};

#[repr(C)]
pub struct Location {
    file: &'static str,
    line: u32,
    column: u32,
}
// The panic locations are data from the node, independent of the local build path.
const FILE: &str = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs";

mod target {
    use super::{writers::*, *};

    #[inline(always)]
    fn append(out: &mut Vec<u8>, bytes: &[u8]) {
        out.reserve(bytes.len());
        let len = out.len();
        // SAFETY: reserve made room for all the bytes. The borrowed source
        // cannot overlap the exclusive destination. Publish only initialized bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out.as_mut_ptr().add(len), bytes.len());
            out.set_len(len.wrapping_add(bytes.len()));
        }
    }

    #[inline(always)]
    fn field<T>(
        m: &mut Map,
        name: &str,
        value: &T,
        write: impl FnOnce(&mut Serializer, &T) -> Status,
    ) -> Status {
        key(m, name);
        if m.tag == 1 {
            // SAFETY: both the message and the source location are static.
            unsafe {
                invalid_state(
                    "internal error: entered unreachable code",
                    &Location {
                        file: FILE,
                        line: 664,
                        column: 42,
                    },
                )
            }
        }
        let s = &mut *m.ser;
        append(s.out, b": ");
        write(s, value)?;
        s.has_value = true;
        Ok(())
    }

    #[no_mangle]
    pub fn serialize(x: &Exchange, s: &mut Serializer) -> Status {
        let out = &mut *s.out;
        if s.depth == usize::MAX {
            // SAFETY: the diverging panic helper receives a static location.
            unsafe {
                add_overflow(&Location {
                    file: FILE,
                    line: 2022,
                    column: 9,
                })
            }
        }
        s.depth = s.depth.wrapping_add(1);
        s.has_value = false;
        append(out, b"{");
        let mut m = Map {
            tag: 0,
            state: 1,
            ser: s,
        };
        field(&mut m, "ctx", &x.ctx, |s, v| ctx(v, s))?;
        field(&mut m, "cls", &x.cls, cls)?;
        field(&mut m, "scl", &x.scl, |s, v| scl(v, s))?;
        field(&mut m, "ftr", &x.ftr, |s, v| ftr(v, s))?;
        ust(&mut m, &x.ust)?;
        chn(&mut m, &x.chn)?;
        if m.tag != 0 {
            fn invalid() -> NonZeroUsize {
                // SAFETY: the helper consumes the code and returns a nonzero error.
                unsafe { syntax(Code::Invalid, 0, 0) }
            }
            return Err(invalid());
        }
        pdl(&mut m, "pdl", &x.pdl)?;
        ua_r(&mut m, &x.ua_r)?;
        blp(&mut m, &x.blp)?;
        qus(&mut m, &x.qus)?;
        ctr(&mut m, &x.ctr)?;
        uac(&mut m, &x.uac)?;
        vlt(&mut m, &x.vlt)?;
        hcm(&mut m, &x.hcm)?;
        pmu(&mut m, &x.pmu)?;
        msc(&mut m, &x.msc)?;
        aux(&mut m, &x.aux)?;
        finish(&mut m);
        Ok(())
    }
}

fn main() {}
