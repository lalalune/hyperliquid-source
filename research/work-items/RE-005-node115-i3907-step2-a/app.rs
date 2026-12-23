//! RE-005 #3907. One header at all three size calls. MIT.
//! The four external field codecs emit scalar markers only. These make the
//! order, input and length of each opaque call observable in fixtures.
use size_model::*;
use std::hint::black_box;
use std::sync::Arc;
#[cfg(not(fixtures))]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

#[repr(C)]
pub struct Payload {
    pub words: Vec<[u8; 32]>,
    pub rest: [u64; 35],
}
#[repr(C)]
pub struct Prefix {
    pub payload: Payload,
    pub a: [u64; 4],
    pub b: [u64; 4],
    pub last: u8,
}
#[repr(C)]
pub struct View<'a> {
    pub a: [u64; 4],
    pub b: [u64; 4],
    pub last: &'a u8,
}
#[inline(never)]
fn write_view<E: Encoder>(v: &View<'_>, e: &mut E) -> Res {
    varint_usize(e.writer(), *black_box(v).last as usize)
}
#[inline(never)]
fn write_payload<E: Encoder>(v: &Payload, e: &mut E) -> Res {
    varint_usize(e.writer(), v.words.len())
}
// The count is shared. The second pass constructs the same view inline.
impl Prefix {
    #[inline(always)]
    fn fields<E: Encoder>(&self, e: &mut E) -> Res {
        write_view(
            &View {
                last: &self.last,
                a: self.a,
                b: self.b,
            },
            e,
        )?;
        write_payload(&self.payload, e)?;
        Ok(())
    }
    #[inline(never)]
    fn count<E: Encoder>(&self, e: &mut E) -> Res {
        self.fields(e)
    }
}
#[repr(C)]
pub struct Row {
    pub prefix: Prefix,
    pub body: Vec<Arc<Vec<u8>>>,
}
impl Encode for Row {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        if E::W::COUNT {
            self.prefix.count(e)?;
        } else {
            self.prefix.fields(e)?;
        }
        let parts = self.body.as_slice();
        length(e, parts.len())?;
        for p in parts {
            p.encode(e)?;
        }
        Ok(())
    }
}
#[inline]
fn length<E: Encoder>(e: &mut E, n: usize) -> Res {
    varint_usize(e.writer(), n)
}
pub struct Rows(pub Vec<Row>);
impl Encode for Rows {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        length(e, self.0.len())?;
        for r in &self.0 {
            r.encode(e)?;
        }
        Ok(())
    }
}
pub struct Opt(pub Option<Rows>);
impl Encode for Opt {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        match &self.0 {
            None => 0u8.encode(e),
            Some(v) => {
                1u8.encode(e)?;
                v.encode(e)?;
                Ok(())
            }
        }
    }
}
#[inline(never)]
pub fn reserve_users_app(a: &mut Vec<u64>, b: &mut Vec<u32>, n: usize) {
    a.reserve(n);
    b.reserve(n + 1);
}
pub mod keep {
    use super::*;
    #[inline(never)]
    pub fn f() {
        black_box(<Rows as Encode>::encode::<EncoderImpl<SizeWriter, Configuration>> as *const ());
        black_box(<Rows as Encode>::encode::<EncoderImpl<VecWriter, Configuration>> as *const ());
    }
}
#[cfg(not(fixtures))]
fn main() {
    keep::f();
    black_box(write_view::<Size> as *const ());
    black_box(write_payload::<Size> as *const ());
    black_box(write_view::<EncoderImpl<VecWriter, Configuration>> as *const ());
    black_box(write_payload::<EncoderImpl<VecWriter, Configuration>> as *const ());
    black_box(tuple as *const ());
    black_box(Prefix::count::<EncoderImpl<SizeWriter, Configuration>> as *const ());
    size_model::reserve_users(&mut vec![], &mut vec![], std::env::args().count());
    black_box(encode_to_vec_ref::<Opt> as *const ());
    reserve_users_app(&mut vec![], &mut vec![], std::env::args().count());
}
#[repr(C)]
pub struct Extra(pub [u64; 4]);
#[repr(C)]
pub struct Pair {
    pub pad: [u64; 2],
    pub first: Prefix,
    // A present but empty Vec still has a valid capacity.
    pub more: Option<(Prefix, Extra)>,
}
#[repr(C)]
pub struct Second {
    pub pad: [u64; 2],
    pub entries: Vec<([u8; 32], Arc<Vec<u8>>)>,
}
#[inline(never)]
fn count_extra<E: Encoder>(x: &Extra, e: &mut E) -> Res {
    varint_usize(e.writer(), x.0[0] as usize)
}
#[inline(never)]
fn count_entries<E: Encoder>(x: &Vec<([u8; 32], Arc<Vec<u8>>)>, e: &mut E) -> Res {
    varint_usize(e.writer(), x.len())
}
pub type Size = EncoderImpl<SizeWriter, Configuration>;
#[inline]
fn first_part(v: &Pair, e: &mut Size) -> Res {
    v.first.count(e)?;
    match &v.more {
        None => 0u8.encode(e)?,
        Some((x, y)) => {
            1u8.encode(e)?;
            x.count(e)?;
            count_extra(y, e)?;
        }
    }
    Ok(())
}
pub mod combined {
    use super::*;
    #[inline(never)]
    pub fn tuple(v: &(&Pair, &Second), e: &mut Size) -> Res {
        first_part(v.0, e)?;
        count_entries(&v.1.entries, e)?;
        Ok(())
    }
}
use combined::tuple;

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Prefix>() == 376);
    assert!(offset_of!(Prefix, last) == 368);
    assert!(offset_of!(Pair, more) == 392);
    assert!(offset_of!((Prefix, Extra), 1) == 376);
    assert!(size_of::<Option<(Prefix, Extra)>>() == 408);
    assert!(offset_of!(Row, body) == 376);
    assert!(size_of::<Row>() == 400);
    assert!(size_of::<Opt>() == 24);
    assert!(offset_of!(Size, writer) == 16);
};
#[cfg(fixtures)]
include!("fixtures.rs");
