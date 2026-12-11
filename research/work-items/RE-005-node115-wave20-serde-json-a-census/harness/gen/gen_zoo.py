#!/usr/bin/env python3
"""Generate lib_sj/src/zoo.rs: layout zoo + independently authored visitor drivers.

Each zoo type has an out-of-line (#[inline(never)]) Serialize/Deserialize so that
serde_json's generic access methods (MapAccess::next_value_seed, SeqAccess::
next_element_seed, Option<T>::deserialize, VecVisitor<T>::visit_seq, ...) are
instantiated with a Result<T, Error> layout chosen by the zoo type, while the
driver visitors give each instance >= 2 non-inlined call sites."""
import sys
out = sys.argv[1]
Z = []  # (name, def, ctor)
def z(name, body, ctor):
    Z.append((name, body, ctor))
# no-niche, 8-aligned (Result tag word: Err = 1)
for n in list(range(1, 33)) + [36, 40, 48, 64]:
    z(f'W{n}', f'pub struct W{n}(pub [u64; {n}]);', f'W{n}([0; {n}])')
# no-niche, 4-aligned (tag dword)
for n in (1, 2, 3, 4, 5, 6, 7, 9):
    z(f'D{n}', f'pub struct D{n}(pub [u32; {n}]);', f'D{n}([0; {n}])')
# no-niche, 16-aligned
z('Q1', 'pub struct Q1(pub u128);', 'Q1(0)')
z('Q2', 'pub struct Q2(pub [u128; 2]);', 'Q2([0; 2])')
# capacity niche first (Err = isize::MIN): String/Vec headed
z('SS', 'pub struct SS(pub String);', 'SS(String::new())')
z('SV', 'pub struct SV(pub Vec<u64>, pub u64);', 'SV(Vec::new(), 0)')
# Option<String> headed (Err = isize::MIN + 1)
z('OS', 'pub struct OS(pub Option<String>);', 'OS(None)')
z('OS2', 'pub struct OS2(pub Option<Vec<u64>>, pub [u64; 2]);', 'OS2(None, [0; 2])')
# Option<u64> (tag 0/1, Err = 2)
z('OU', 'pub struct OU(pub Option<u64>);', 'OU(None)')
z('OU3', 'pub struct OU3(pub Option<[u64; 3]>);', 'OU3(None)')
z('OD2', 'pub struct OD2(pub Option<[u32; 2]>);', 'OD2(None)')
# box / nonnull at 0 (Err = 0)
z('BX', 'pub struct BX(pub Box<u64>);', 'BX(Box::new(0))')
# bool niche at various offsets
for off_words, extra, nm in ((1, '', 'B8'), (3, '', 'B18'), (3, 'pub c: u32,', 'B1C'), (4, 'pub c: u16,', 'B22'), (2, '', 'B10'), (0, '', 'B0')):
    pad = f'pub a: [u64; {off_words}],' if off_words else ''
    z(nm, f'#[repr(C)] pub struct {nm} {{ {pad} {extra} pub b: bool }}',
      f'{nm} {{ {"a: [0; %d]," % off_words if off_words else ""} {"c: 0," if extra else ""} b: false }}')
# Option<bool> at offset 8 (Err = 3)
z('OB8', '#[repr(C)] pub struct OB8 { pub a: u64, pub b: Option<bool> }', 'OB8 { a: 0, b: None }')
# NonZeroU32 niches
z('NZ8', '#[repr(C)] pub struct NZ8 { pub a: u64, pub b: std::num::NonZeroU32 }', 'NZ8 { a: 0, b: std::num::NonZeroU32::MIN }')
z('NZ24', '#[repr(C)] pub struct NZ24 { pub a: [u64; 4], pub p: u32, pub b: std::num::NonZeroU32 }', 'NZ24 { a: [0; 4], p: 0, b: std::num::NonZeroU32::MIN }')
# wide enum tag (135 data variants -> Err = 0x87)
variants = ', '.join(f'V{i}(u64)' for i in range(135))
z('E87', f'pub enum E87 {{ {variants} }}', 'E87::V0(0)')
# small enums
z('E3', 'pub enum E3 { A(u64), B(u64), C(u64) }', 'E3::A(0)')

# drop-carrying (String head) of various sizes
for n in (0, 1, 2, 3, 4, 5, 6, 8, 10, 13, 16, 21, 29):
    z(f'SD{n}', f'pub struct SD{n}(pub String, pub [u64; {n}]);', f'SD{n}(String::new(), [0; {n}])')
# fieldless enums (u8 tag)
for k in range(2, 13):
    vs = ', '.join(f'V{i}' for i in range(k))
    z(f'FE{k}', f'pub enum FE{k} {{ {vs} }}', f'FE{k}::V0')
# u8-tag enums with u8 payloads
for k in (2, 3, 4, 5, 6):
    vs = ', '.join(f'V{i}(u8)' for i in range(k))
    z(f'BE{k}', f'pub enum BE{k} {{ {vs} }}', f'BE{k}::V0(0)')
# u32 payload enums
for k in (2, 3, 4):
    vs = ', '.join(f'V{i}(u32)' for i in range(k))
    z(f'IE{k}', f'pub enum IE{k} {{ {vs} }}', f'IE{k}::V0(0)')
# u64 payload enums (tag widened)
for k in (2, 4, 5, 6, 8, 10):
    vs = ', '.join(f'V{i}(u64)' for i in range(k))
    z(f'QE{k}', f'pub enum QE{k} {{ {vs} }}', f'QE{k}::V0(0)')
# byte arrays
for n in (1, 2, 4, 8, 16, 20, 32, 33, 64, 65):
    z(f'U{n}', f'pub struct U{n}(pub [u8; {n}]);', f'U{n}([0; {n}])')

R = []
R.append('#![allow(dead_code)]')
R.append('use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};')
R.append('use serde::ser::{Serialize, Serializer};')
R.append('use std::hint::black_box;')
R.append('use std::marker::PhantomData;')
R.append('pub trait Mk { fn mk() -> Self; }')
for name, body, ctor in Z:
    R.append('#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] ' + body)
    R.append(f'impl Mk for {name} {{ #[inline(never)] fn mk() -> Self {{ black_box({ctor}) }} }}')
    R.append(f'impl<\'de> Deserialize<\'de> for {name} {{ #[inline(never)] fn deserialize<D: Deserializer<\'de>>(d: D) -> Result<Self, D::Error> {{ let v = u64::deserialize(d)?; black_box(v); Ok(<{name} as Mk>::mk()) }} }}')
    R.append(f'impl Serialize for {name} {{ #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {{ s.serialize_u64(black_box(self) as *const _ as usize as u64) }} }}')
R.append('''
macro_rules! map_visitor {
    ($v:ident, $k:ty) => {
        pub struct $v<T>(pub PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for $v<T> {
            type Value = usize;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(stringify!($v)) }
            #[inline(never)]
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<usize, A::Error> {
                let mut n = 0usize;
                while let Some(k) = map.next_key::<$k>()? { let v = map.next_value::<T>()?; n += black_box(&k) as *const _ as usize & 1; black_box(&v); }
                Ok(n)
            }
        }
    };
}
map_visitor!(MvStr, &'de str);
map_visitor!(MvU64, u64);
map_visitor!(MvString, String);
macro_rules! seq_visitor {
    ($v:ident, $first:ty) => {
        pub struct $v<T>(pub PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for $v<T> {
            type Value = usize;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(stringify!($v)) }
            #[inline(never)]
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
                let mut n = 0usize;
                let a = seq.next_element::<$first>()?; black_box(&a);
                while let Some(v) = seq.next_element::<T>()? { n += 1; black_box(&v); }
                Ok(n)
            }
        }
    };
}
seq_visitor!(SvU64, u64);
seq_visitor!(SvStr, &'de str);
#[inline(never)]
pub fn drive<T: for<'de> Deserialize<'de>>(b: &[u8], s: &str) -> usize {
    let mut n = 0usize;
    { let mut d = serde_json::Deserializer::from_str(s); n += d.deserialize_map(MvStr::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_str(s); n += d.deserialize_map(MvU64::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_slice(b); n += d.deserialize_map(MvString::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_slice(b); n += d.deserialize_map(MvU64::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_str(s); n += d.deserialize_seq(SvU64::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_str(s); n += d.deserialize_seq(SvStr::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_slice(b); n += d.deserialize_seq(SvU64::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_slice(b); n += d.deserialize_seq(SvStr::<T>(PhantomData)).unwrap_or(0); }
    n
}
#[derive(serde::Serialize)]
pub struct SerA<T> { pub a: Option<T>, pub bb: Box<T>, pub ccc: T, pub dddd: Vec<T>, pub eeeee: Option<Box<T>> }
#[derive(serde::Serialize)]
pub struct SerB<T> { pub x: Option<T>, pub yy: Box<T>, pub zzz: std::collections::BTreeMap<String, T> }
#[inline(never)]
pub fn ser_all<T: Serialize + Mk>() -> usize {
    let a = SerA { a: Some(T::mk()), bb: Box::new(T::mk()), ccc: T::mk(), dddd: vec![T::mk()], eeeee: Some(Box::new(T::mk())) };
    let b = SerB { x: Some(T::mk()), yy: Box::new(T::mk()), zzz: std::collections::BTreeMap::new() };
    let (a, b) = (black_box(a), black_box(b));
    let mut n = 0usize;
    n += serde_json::to_vec(&a).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_vec_pretty(&a).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_string(&b).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_vec_pretty(&b).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_string_pretty(&a).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_vec(&b).map(|x| x.len()).unwrap_or(1);
    n
}
#[inline(never)]
pub fn drive_all<T: for<'de> Deserialize<'de> + Serialize + Ord + std::hash::Hash + Mk>(b: &[u8], s: &str) -> usize {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
    ser_all::<T>() + drive::<T>(b, s) + drive::<Option<T>>(b, s) + drive::<Vec<T>>(b, s) + drive::<Box<T>>(b, s)
        + drive::<VecDeque<T>>(b, s) + drive::<(u64, T)>(b, s) + drive::<(T, u64)>(b, s)
        + serde_json::from_str::<VecDeque<T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_slice::<VecDeque<T>>(b).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<BTreeSet<T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_slice::<HashSet<T>>(b).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<BTreeMap<String, T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_slice::<HashMap<String, T>>(b).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<BTreeMap<u64, T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<(u64, T)>(s).map(|v| v.0 as usize).unwrap_or(0)
        + serde_json::from_slice::<(T, T)>(b).map(|v| black_box(&v) as *const _ as usize & 1).unwrap_or(0)
        + serde_json::from_str::<Vec<T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_slice::<Vec<T>>(b).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<Option<T>>(s).map(|v| v.is_some() as usize).unwrap_or(0)
        + serde_json::from_slice::<Option<T>>(b).map(|v| v.is_some() as usize).unwrap_or(0)
}
''')
std_types = ['u64', 'u32', 'u16', 'u8', 'i64', 'i32', 'bool', 'String', 'Option<u64>', 'Option<String>',
             'Vec<u64>', 'Vec<String>', 'Vec<u8>', '(u64, u64)', 'Option<bool>', 'char', 'u128']
for t in std_types:
    R.append(f'impl Mk for {t} {{ #[inline(never)] fn mk() -> Self {{ black_box(Default::default()) }} }}')
R.append('pub fn run_all(b: &[u8], s: &str) -> usize {\n    let mut n = 0usize;')
for name, _, _ in Z:
    R.append(f'    n += drive_all::<{name}>(b, s);')
for t in std_types:
    R.append(f'    n += drive_all::<{t}>(b, s);')
R.append('    n\n}')
open(out, 'w').write('\n'.join(R) + '\n')
print(len(Z), 'zoo types', len(std_types), 'std types')
