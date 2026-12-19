//! serde_json pretty writers for the rows of a first-party `L1Map<K, V>`, written as an array of pairs.
//! Compiled only, never run: `mk` invents references so that nothing is folded away.
use serde::ser::{Serialize, SerializeSeq, Serializer};
use std::hint::black_box as bb;

#[allow(dead_code)]
pub mod l1_map;
use l1_map::L1Map;

#[inline(never)]
fn hex<'a>(v: &'a mut [u8], b: &[u8]) -> &'a str {
    v[0] = b'0';
    v[1] = b'x';
    let mut i = 2;
    for x in b {
        v[i] = b"0123456789abcdef"[(x >> 4) as usize];
        v[i + 1] = b"0123456789abcdef"[(x & 15) as usize];
        i += 2;
    }
    unsafe { std::str::from_utf8_unchecked(&v[..i]) }
}

#[inline(never)]
fn raw<S: Serializer>(v: &mut [u8], b: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if b.is_empty() { s.serialize_str("0x") } else { s.serialize_str(hex(v, b)) }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H256(pub [u8; 32]);
impl Serialize for H160 {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut x = [0u8; 42];
        raw(&mut x, &self.0, s)
    }
}
impl Serialize for H256 {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut x = [0u8; 66];
        raw(&mut x, &self.0, s)
    }
}

/// A value of `8 * N` bytes whose writer stays out of line.
pub struct V<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for V<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        bb(&self.0);
        s.serialize_u32(0)
    }
}


pub struct P<const N: usize>(pub std::num::NonZeroU64, pub [u64; N]);
impl<const N: usize> Serialize for P<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        bb(&self.1);
        s.serialize_u32(0)
    }
}

pub struct U<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for U<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        bb(&self.0);
        s.serialize_u32(1)
    }
}
#[repr(C)]
pub struct RowC<K, X>(pub u64, pub X, pub K);
pub struct RowsC<K, X>(pub Vec<RowC<K, X>>);
pub struct ItC<'a, K, X>(std::slice::Iter<'a, RowC<K, X>>);
impl<'a, K, X> Iterator for ItC<'a, K, X> {
    type Item = (&'a K, &'a X); #[inline]
    fn next(&mut self) -> Option<Self::Item> { self.0.next().map(|r| (&r.2, &r.1)) }
    fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
}
impl<'a, K, X> IntoIterator for &'a RowsC<K, X> {
    type Item = (&'a K, &'a X);
    type IntoIter = ItC<'a, K, X>;
    fn into_iter(self) -> Self::IntoIter { ItC(self.0.iter()) }
}
impl<K: Serialize, X: Serialize> Serialize for RowsC<K, X> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self) }
}
#[inline(never)]
fn write_c<K: Serialize + 'static, X: Serialize + 'static>(s: &mut Ser<'_>) {
    let m: &RowsC<K, X> = bb(unsafe { &*(std::ptr::without_provenance::<RowsC<K, X>>(bb(16))) });
    bb(m.serialize(&mut *s)).ok();
}

type Ser<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;

#[inline]
fn hint<I: Iterator>(i: &I) -> Option<usize> {
    match i.size_hint() {
        (lo, Some(hi)) if lo == hi => Some(lo),
        _ => None,
    }
}

#[inline(never)]
fn mk<K: Ord + 'static, X: 'static>() -> &'static L1Map<K, X> {
    bb(unsafe { &*(std::ptr::without_provenance::<L1Map<K, X>>(bb(16))) })
}

/// One way to write the same loop. Each form lives in its own module so that codegen units split as in larger crates.
macro_rules! form {
    ($module:ident, $map:ident, $s:ident, $body:expr) => {
        mod $module {
            use super::*;
            pub struct Rows<'a, K, X>(pub &'a L1Map<K, X>);
            impl<K: Serialize + Ord, X: Serialize> Serialize for Rows<'_, K, X> {
                #[inline]
                fn serialize<S: Serializer>(&self, $s: S) -> Result<S::Ok, S::Error> {
                    let $map = self.0;
                    $body
                }
            }
            #[inline(never)]
            fn write<K: Serialize + Ord + 'static, X: Serialize + 'static>(m: &L1Map<K, X>, s: &mut Ser<'_>) {
                bb(Rows(bb(m)).serialize(&mut *s)).ok();
            }
            fn values<K: Serialize + Ord + 'static>(s: &mut Ser<'_>) {
                write::<K, V<1>>(mk(), s);
                write::<K, V<2>>(mk(), s);
                write::<K, V<3>>(mk(), s);
                write::<K, V<4>>(mk(), s);
                write::<K, V<5>>(mk(), s);
                write::<K, V<6>>(mk(), s);
                write::<K, V<7>>(mk(), s);
                write::<K, V<8>>(mk(), s);
                write::<K, V<10>>(mk(), s);
                write::<K, V<12>>(mk(), s);
                write::<K, V<15>>(mk(), s);
                write::<K, V<20>>(mk(), s);
                write::<K, V<30>>(mk(), s);
                write::<K, u64>(mk(), s);
                write::<K, f64>(mk(), s);
                write::<K, H160>(mk(), s);
                write::<K, String>(mk(), s);
                write::<K, (u64, u64)>(mk(), s);
                write::<K, (H160, u64)>(mk(), s);
                write::<K, P<2>>(mk(), s);
                write::<K, P<3>>(mk(), s);
                write::<K, P<4>>(mk(), s);
            }
            #[inline(never)]
            pub fn all(s: &mut Ser<'_>) {
                values::<H160>(s);
                values::<H256>(s);
                values::<u32>(s);
                values::<u64>(s);
                values::<String>(s);
                values::<(u64, u64)>(s);
            }
        }
    };
}

form!(by_ref, m, s, {
    let mut it = m.iter();
    let mut q = s.serialize_seq(hint(&it))?;
    for x in &mut it {
        q.serialize_element(&x)?;
    }
    q.end()
});
form!(rebuilt_pair, m, s, {
    let it = m.iter();
    let mut q = s.serialize_seq(hint(&it))?;
    for (k, v) in it {
        q.serialize_element(&(k, v))?;
    }
    q.end()
});
form!(lower_bound, m, s, {
    let it = m.iter();
    let mut q = s.serialize_seq(Some(it.size_hint().0))?;
    for x in it {
        q.serialize_element(&x)?;
    }
    q.end()
});
form!(collect, m, s, s.collect_seq(m.iter()));
form!(collect_map, m, s, s.collect_seq(m));
form!(collect_mapped, m, s, s.collect_seq(m.iter().map(|(k, v)| (k, v))));


mod vm {
    use super::*;
    pub struct VecMap<K, X>(pub Vec<(X, K)>);
    pub struct It<'a, K, X>(std::slice::Iter<'a, (X, K)>);
    impl<'a, K, X> Iterator for It<'a, K, X> {
        type Item = (&'a K, &'a X); #[inline]
        fn next(&mut self) -> Option<Self::Item> { self.0.next().map(|r| (&r.1, &r.0)) }
        fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
    }
    impl<'a, K, X> IntoIterator for &'a VecMap<K, X> {
        type Item = (&'a K, &'a X);
        type IntoIter = It<'a, K, X>;
        fn into_iter(self) -> Self::IntoIter { It(self.0.iter()) }
    }
    impl<K: Serialize, X: Serialize> Serialize for VecMap<K, X> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self) }
    }
    #[inline(never)]
    fn write<K: Serialize + 'static, X: Serialize + 'static>(s: &mut Ser<'_>) {
        let m: &VecMap<K, X> = bb(unsafe { &*(std::ptr::without_provenance::<VecMap<K, X>>(bb(16))) });
        bb(m.serialize(&mut *s)).ok();
    }

    pub struct Rows3<K, X>(pub Vec<(u64, X, K)>);
    pub struct It3<'a, K, X>(std::slice::Iter<'a, (u64, X, K)>);
    impl<'a, K, X> Iterator for It3<'a, K, X> {
        type Item = (&'a K, &'a X); #[inline]
        fn next(&mut self) -> Option<Self::Item> { self.0.next().map(|r| (&r.2, &r.1)) }
        fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
    }
    impl<'a, K, X> IntoIterator for &'a Rows3<K, X> {
        type Item = (&'a K, &'a X);
        type IntoIter = It3<'a, K, X>;
        fn into_iter(self) -> Self::IntoIter { It3(self.0.iter()) }
    }
    impl<K: Serialize, X: Serialize> Serialize for Rows3<K, X> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self) }
    }
    #[inline(never)]
    fn write3<K: Serialize + 'static, X: Serialize + 'static>(s: &mut Ser<'_>) {
        let m: &Rows3<K, X> = bb(unsafe { &*(std::ptr::without_provenance::<Rows3<K, X>>(bb(16))) });
        bb(m.serialize(&mut *s)).ok();
    }
    #[inline(never)]
    pub fn all(s: &mut Ser<'_>) {
        write::<H160, V<1>>(s); write::<H160, V<2>>(s); write::<H160, V<3>>(s); write::<H160, V<4>>(s);
        write::<H160, V<5>>(s); write::<H160, V<6>>(s); write::<H160, V<8>>(s);
        write::<H256, V<4>>(s); write::<H160, P<1>>(s); write::<H160, P<2>>(s); write::<H160, P<3>>(s); write::<H160, P<4>>(s); write::<H160, P<5>>(s); write3::<H160, P<7>>(s); write3::<H160, U<7>>(s); write3::<H160, V<8>>(s); write3::<H160, P<6>>(s); write::<H160, P<8>>(s); write::<H160, P<10>>(s); write::<u64, V<4>>(s); write::<H160, u64>(s); write::<H160, String>(s);
    }
}

fn main() {
    let mut v = Vec::new();
    let mut s = serde_json::Serializer::with_formatter(&mut v, serde_json::ser::PrettyFormatter::with_indent(bb(b"  ")));
    by_ref::all(&mut s);
    rebuilt_pair::all(&mut s);
    lower_bound::all(&mut s);
    collect::all(&mut s);
    collect_map::all(&mut s);
    collect_mapped::all(&mut s);
    vm::all(&mut s);
    write_c::<H160, U<6>>(&mut s);
    write_c::<H160, U<9>>(&mut s);
    write_c::<H160, U<8>>(&mut s);
    bb(&v);
}
