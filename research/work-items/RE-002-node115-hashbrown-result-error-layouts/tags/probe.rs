#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::collections::{BTreeSet, BTreeMap};
use serde_json::Error as JsonError;


#[repr(u8)]
enum Byte<T> { One(T), Two(Vec<T>) }
#[repr(u32)]
enum Word<T> { One(T), Two(Vec<T>) }
#[repr(u128)]
enum Wide<T> { One(T), Two(Vec<T>), Three(Box<T>), Four, Five }
#[repr(u8)]
enum Marker { A,B,C,D,E,F,G,H,I,J,K,L,M,N,O,P,Q,R,S,T,U,V,W }
#[repr(u32)]
enum Pair { A, B }
#[repr(C)]
struct Padded<T, const N: usize>([u64; N], T);
#[repr(C)]
struct Prefix<T, const N: usize>(Pair, [u32; N], T);

fn keep<T>() {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
}
fn json<T>() {
    keep::<Result<T,JsonError>>();
}
#[repr(C)]
struct Combined<T>([u64;2], Wide<T>, Vec<bytes::Bytes>);

fn shapes<T>() {
    keep::<Combined<T>>();
    json::<Combined<T>>();
    keep::<T>();
    keep::<Byte<T>>();
    keep::<Word<T>>();
    keep::<Wide<T>>();
    json::<Byte<T>>();
    json::<Padded<Word<T>,1>>();
    json::<Padded<Word<T>,3>>();
    json::<Prefix<T,3>>();
    json::<Padded<Wide<T>,2>>();
}

#[inline(never)]
fn decode(buf: &[u8]) -> serde_json::Result<Vec<u8>> {
    let doc = serde_json::from_slice::<serde_json::Value>(buf)?;
    serde_json::to_vec_pretty(&doc)
}

#[repr(C)]
struct Marked<T>(Marker, T);

fn map<K,V>() {
    json::<Marked<BTreeMap<K,V>>>();
    black_box(std::collections::btree_map::IntoIter::<K,V>::next as fn(&mut _) -> _);
    #[cfg(error)]
    keep::<std::collections::btree_map::IntoIter<K,V>>();
}

fn set<K>() {
    json::<Marked<BTreeSet<K>>>();
    black_box(std::collections::btree_set::IntoIter::<K>::next as fn(&mut _) -> _);
    #[cfg(error)]
    keep::<std::collections::btree_set::IntoIter<K>>();
}

fn main() {
    black_box(decode as fn(&[u8]) -> _);
    #[cfg(io)]
    black_box(std::mem::drop as fn(std::io::Error));
    #[cfg(error)]
    keep::<JsonError>();
    shapes::<(Vec<Vec<String>>, Vec<bytes::Bytes>, BTreeMap<String,String>)>();
    set::<u8>();
    set::<u64>();
    set::<[u64;2]>();
    set::<[u8;20]>();
    map::<u64,u64>();
    map::<[u64;2],()>();
    map::<(),[u64;2]>();
    map::<[u8;20],()>();
    map::<u8,u8>();
    map::<u32,u64>();
    map::<[u8;16],u8>();
    shapes::<Vec<Vec<String>>>();
    shapes::<Vec<bytes::Bytes>>();
    shapes::<BTreeMap<String,String>>();
    shapes::<serde::__private::de::Content<'static>>();
    shapes::<serde_json::Value>();
    json::<Padded<serde::__private::de::Content<'static>,1>>();
    json::<bytes::Bytes>();
    json::<Vec<[u8;16]>>();
    json::<Vec<[u64;2]>>();
    json::<Padded<BTreeSet<u8>,0>>();
    json::<(Marker,BTreeSet<u8>)>();
    json::<Padded<Word<Vec<bytes::Bytes>>,0>>();
    json::<Padded<Word<Vec<bytes::Bytes>>,2>>();
    json::<Padded<Byte<Vec<bytes::Bytes>>,0>>();
    json::<Word<Vec<bytes::Bytes>>>();
    json::<Prefix<BTreeMap<String,String>,1>>();
}
