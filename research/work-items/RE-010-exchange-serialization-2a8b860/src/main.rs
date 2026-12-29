// Inferred exchange serializer for node #115. Only target::serialize is compared.
#[cfg(test)]
#[path = "../tests/fixtures.rs"]
mod fixtures;
#[cfg(test)]
mod tests;

#[derive(Debug, PartialEq)]
pub enum WriteError {
    Marker(u64),
    Data(u64),
}

#[derive(Debug, PartialEq)]
pub enum Error {
    Write(WriteError),
    Length,
    Model,
    Depth,
    Message(String),
}

impl From<WriteError> for Error {
    fn from(e: WriteError) -> Self {
        Self::Write(e)
    }
}

type Status = Result<(), Error>;

#[repr(C)]
pub struct Serializer {
    #[cfg(not(test))]
    writer: usize,
    #[cfg(test)]
    writer: Box<fixtures::Trace>,
    config: [u8; 3],
    named: bool,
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
}

// Out-of-line stand-ins preserve the argument order and result ABI.
// Test builds dispatch the same calls to a recording writer.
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
                    Ok($ok)
                }
            }
        }
    }

    type Header = Result<[u8; 2], WriteError>;
    writer!(map(s: &mut Serializer, len: u32) -> Header, [0; 2]);
    writer!(array(s: &mut Serializer, len: u32) -> Header, [0; 2]);
    writer!(key(s: &mut Serializer, name: &str) -> Result<(), WriteError>, ());
    writer!(ctx(v: &[u8; 0x80], s: &mut Serializer) -> Status, ());
    writer!(cls(s: &mut Serializer, name: &str, v: &[u8; 0x18]) -> Status, ());
    writer!(scl(v: &[u8; 0x5f0], s: &mut Serializer) -> Status, ());
    writer!(ftr(v: &[u8; 0x190], s: &mut Serializer) -> Status, ());
    writer!(ust(s: &mut Serializer, v: &[u8; 0x48]) -> Status, ());
    writer!(chn(s: &mut Serializer, v: u8) -> Status, ());
    writer!(pdl(s: &mut Serializer, v: u8) -> Status, ());
    writer!(ua_r(s: &mut Serializer, v: &[u8; 0x20]) -> Status, ());
    writer!(blp(s: &mut Serializer, v: &[u8; 0x150]) -> Status, ());
    writer!(qus(s: &mut Serializer, v: &[u8; 0x18]) -> Status, ());
    writer!(ctr(s: &mut Serializer, v: &[u8; 0x100]) -> Status, ());
    writer!(uac(s: &mut Serializer, v: &[u8; 0x48]) -> Status, ());
    writer!(vlt(s: &mut Serializer, v: &[u8; 0x20]) -> Status, ());
    writer!(hcm(s: &mut Serializer, v: u8) -> Status, ());
    writer!(pmu(s: &mut Serializer, v: u64) -> Status, ());
    writer!(msc(s: &mut Serializer, v: &[u8; 0x40]) -> Status, ());
    writer!(aux(s: &mut Serializer) -> Status, ());
}

mod target {
    use super::{writers::*, *};

    #[inline(always)]
    fn field(
        s: &mut Serializer,
        name: &str,
        write: impl FnOnce(&mut Serializer) -> Status,
    ) -> Status {
        if s.named {
            key(s, name)?;
        }
        write(s)
    }

    #[no_mangle]
    pub fn serialize(x: &Exchange, s: &mut Serializer) -> Status {
        if s.named {
            map(s, 17)?;
        } else {
            array(s, 17)?;
        }
        field(s, "ctx", |s| ctx(&x.ctx, s))?;
        field(s, "cls", |s| cls(s, "Clearinghouses", &x.cls))?;
        field(s, "scl", |s| scl(&x.scl, s))?;
        field(s, "ftr", |s| ftr(&x.ftr, s))?;
        field(s, "ust", |s| ust(s, &x.ust))?;
        // From here each helper handles its own optional key.
        chn(s, x.chn)?;
        pdl(s, x.pdl)?;
        ua_r(s, &x.ua_r)?;
        blp(s, &x.blp)?;
        qus(s, &x.qus)?;
        ctr(s, &x.ctr)?;
        uac(s, &x.uac)?;
        vlt(s, &x.vlt)?;
        hcm(s, x.hcm)?;
        pmu(s, x.pmu)?;
        msc(s, &x.msc)?;
        aux(s)?;
        Ok(())
    }
}

fn main() {}
