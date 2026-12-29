// Observe calls at the serializer boundary without implementing the wire format.
use super::*;
use Call::*;

#[derive(Debug, PartialEq)]
pub enum Call {
    Map(u32),
    Array(u32),
    Key(String),
    Ref(&'static str, usize),
    Clearing(String, usize),
    Scalar(&'static str, u64),
    Aux,
}

#[derive(Default)]
pub struct Trace {
    pub calls: Vec<Call>,
    pub fail_at: Option<usize>,
    pub toggle_after: Vec<usize>,
}

pub fn serializer(named: bool) -> Serializer {
    Serializer {
        writer: Box::default(),
        config: [0; 3],
        named,
    }
}

pub fn exchange() -> Exchange {
    Exchange {
        ctx: [0; 0x80],
        scl: [0; 0x5f0],
        blp: [0; 0x150],
        cls: [0; 0x18],
        ftr: [0; 0x190],
        ust: [0; 0x48],
        uac: [0; 0x48],
        ua_r: [0; 0x20],
        vlt: [0; 0x20],
        msc: [0; 0x40],
        ctr: [0; 0x100],
        qus: [0; 0x18],
        pmu: 0xfedc_ba98_7654_3210,
        pdl: 1,
        hcm: 2,
        chn: 3,
    }
}

fn fails(s: &mut Serializer, call: Call) -> bool {
    let i = s.writer.calls.len();
    s.writer.calls.push(call);
    if s.writer.toggle_after.contains(&i) {
        s.named = !s.named;
    }
    s.writer.fail_at == Some(i)
}

pub fn map(s: &mut Serializer, n: u32) -> Result<[u8; 2], WriteError> {
    if fails(s, Map(n)) {
        return Err(WriteError::Marker(u64::MAX));
    }
    Ok([0xde, 0])
}

pub fn array(s: &mut Serializer, n: u32) -> Result<[u8; 2], WriteError> {
    if fails(s, Array(n)) {
        return Err(WriteError::Data(0x1234));
    }
    Ok([0xdc, 0])
}

pub fn key(s: &mut Serializer, name: &str) -> Result<(), WriteError> {
    if fails(s, Key(name.into())) {
        return Err(WriteError::Data(s.writer.calls.len() as u64));
    }
    Ok(())
}

fn value(s: &mut Serializer, call: Call) -> Status {
    if fails(s, call) {
        return Err(Error::Message(format!("field {}", s.writer.calls.len())));
    }
    Ok(())
}

pub fn cls(s: &mut Serializer, name: &str, v: &[u8]) -> Status {
    value(s, Clearing(name.into(), v.as_ptr() as usize))
}

pub fn ctx(v: &[u8], s: &mut Serializer) -> Status {
    value(s, Ref("ctx", v.as_ptr() as usize))
}

pub fn scl(v: &[u8], s: &mut Serializer) -> Status {
    value(s, Ref("scl", v.as_ptr() as usize))
}

pub fn ftr(v: &[u8], s: &mut Serializer) -> Status {
    value(s, Ref("ftr", v.as_ptr() as usize))
}

macro_rules! by_ref {
    ($($name:ident),*) => {$(
        pub fn $name(s: &mut Serializer, v: &[u8]) -> Status {
            value(s, Ref(stringify!($name), v.as_ptr() as usize))
        }
    )*};
}

by_ref!(ust, ua_r, blp, qus, ctr, uac, vlt, msc);

pub fn chn(s: &mut Serializer, v: u8) -> Status {
    value(s, Scalar("chn", v.into()))
}

pub fn pdl(s: &mut Serializer, v: u8) -> Status {
    value(s, Scalar("pdl", v.into()))
}

pub fn hcm(s: &mut Serializer, v: u8) -> Status {
    value(s, Scalar("hcm", v.into()))
}

pub fn pmu(s: &mut Serializer, v: u64) -> Status {
    value(s, Scalar("pmu", v))
}

pub fn aux(s: &mut Serializer) -> Status {
    value(s, Aux)
}
