// Test writers emit compact placeholder values and record the call boundaries.
use super::*;
use std::cell::RefCell;

#[derive(Default)]
pub struct Trace {
    pub keys: Vec<(String, u8, bool, usize)>,
    pub values: Vec<(String, usize)>,
    pub before_separator: Vec<(usize, usize)>,
    pub after_separator: Vec<(usize, usize)>,
    pub fail: Option<usize>,
    pub invalid_key: Option<usize>,
    pub change_tag: Option<u8>,
    pub finished: usize,
    pub syntax_calls: usize,
}

// Keep instrumentation outside the measured serializer and map layouts.
thread_local! {
    static TRACE: RefCell<Trace> = RefCell::default();
}

pub fn trace<R>(f: impl FnOnce(&mut Trace) -> R) -> R {
    TRACE.with_borrow_mut(f)
}

pub fn serializer(out: &mut Vec<u8>) -> Serializer<'_> {
    trace(|t| *t = Trace::default());
    Serializer {
        out,
        indent: b"  ",
        depth: 0,
        has_value: true,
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
        aux: 4,
    }
}

fn quoted_key(m: &mut Map, name: &str) {
    if m.state != 1 {
        m.ser.out.push(b',');
    }
    m.state = 2;
    m.ser.out.push(b'"');
    m.ser.out.extend_from_slice(name.as_bytes());
    m.ser.out.push(b'"');
}

pub fn key(m: &mut Map, name: &str) {
    let state = m.state;
    quoted_key(m, name);
    let s = &mut *m.ser;
    trace(|t| {
        if t.invalid_key == Some(t.keys.len()) {
            m.tag = 1;
        }
        t.keys.push((name.into(), state, s.has_value, s.depth));
        t.before_separator.push((s.out.len(), s.out.capacity()));
    });
}

fn value<T>(s: &mut Serializer, name: &str, v: &T) -> Status {
    let error = trace(|t| {
        let i = t.values.len();
        if i < 4 {
            t.after_separator.push((s.out.len(), s.out.capacity()));
        }
        t.values.push((name.into(), std::ptr::from_ref(v) as usize));
        (t.fail == Some(i)).then(|| NonZeroUsize::new(100 + i).unwrap())
    });
    if let Some(e) = error {
        return Err(e);
    }
    s.out.push(b'0');
    Ok(())
}

pub fn ctx(v: &[u8; 0x80], s: &mut Serializer) -> Status {
    value(s, "ctx", v)
}
pub fn cls(s: &mut Serializer, v: &[u8; 0x18]) -> Status {
    value(s, "cls", v)
}
pub fn scl(v: &[u8; 0x5f0], s: &mut Serializer) -> Status {
    value(s, "scl", v)
}
pub fn ftr(v: &[u8; 0x190], s: &mut Serializer) -> Status {
    value(s, "ftr", v)
}

fn outlined<T>(m: &mut Map, name: &str, v: &T) -> Status {
    quoted_key(m, name);
    m.ser.out.extend_from_slice(b": ");
    value(m.ser, name, v)?;
    m.ser.has_value = true;
    Ok(())
}

pub fn chn(m: &mut Map, v: &u8) -> Status {
    let result = outlined(m, "chn", v);
    if let Some(tag) = trace(|t| t.change_tag) {
        m.tag = tag;
    }
    result
}

pub fn pdl(m: &mut Map, name: &str, v: &u8) -> Status {
    outlined(m, name, v)
}

macro_rules! fields {
    ($($name:ident: $ty:ty),*) => {$(
        pub fn $name(m: &mut Map, v: &$ty) -> Status {
            outlined(m, stringify!($name), v)
        }
    )*};
}

fields!(ust: [u8; 0x48], blp: [u8; 0x150], qus: [u8; 0x18], ctr: [u8; 0x100],
        uac: [u8; 0x48], vlt: [u8; 0x20], hcm: u8, pmu: u64, msc: [u8; 0x40], aux: u8);

pub fn ua_r(m: &mut Map, v: &[u8; 0x20]) -> Status {
    outlined(m, "uaR", v)
}

pub fn finish(m: &mut Map) {
    trace(|t| t.finished += 1);
    m.ser.depth -= 1;
    m.ser.out.push(b'}');
}

pub unsafe fn syntax(code: Code, line: usize, column: usize) -> NonZeroUsize {
    assert!(matches!(code, Code::Invalid));
    assert_eq!((line, column), (0, 0));
    trace(|t| t.syntax_calls += 1);
    NonZeroUsize::new(0xcafe).unwrap()
}

pub unsafe fn invalid_state(msg: &str, loc: &Location) -> ! {
    assert_eq!((loc.file, loc.line, loc.column), (FILE, 664, 42));
    panic!("{msg}")
}

pub unsafe fn add_overflow(loc: &Location) -> ! {
    assert_eq!((loc.file, loc.line, loc.column), (FILE, 2022, 9));
    panic!("depth overflow")
}
