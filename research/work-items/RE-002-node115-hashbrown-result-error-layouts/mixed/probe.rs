#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::collections::{BTreeSet, BTreeMap};
use serde_json::Error as JsonError;
use rmp_serde::decode::Error as MsgError;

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
fn shapes<T>() {
    json::<Byte<T>>();
    json::<Padded<Word<T>,1>>();
    json::<Padded<Word<T>,3>>();
    json::<Prefix<T,3>>();
    json::<Padded<Wide<T>,2>>();
}
fn msg<const N: usize>() {
    keep::<Result<(Vec<u32>, [u64;N]), MsgError>>();
    keep::<Result<(Vec<String>, [u64;N]), MsgError>>();
    keep::<Result<(Vec<Vec<u8>>, [u64;N]), MsgError>>();
    keep::<Result<(Vec<u32>, [u128;N]), MsgError>>();
    keep::<Result<(Vec<String>, [u128;N]), MsgError>>();
}
#[inline(never)]
fn erase<T: std::error::Error+'static>(v: &T) -> &dyn std::error::Error { v }

fn vector<T>() {
    black_box(std::mem::drop as fn(Result<Vec<T>,JsonError>));
    black_box(std::mem::drop as fn(Result<Vec<T>,MsgError>));
}

fn main() {
    vector::<u128>();
    vector::<[u8;16]>();
    vector::<[u64;2]>();
    vector::<[u32;4]>();
    vector::<[u16;8]>();
    vector::<i128>();
    #[cfg(json)]
    black_box(erase::<JsonError> as fn(&JsonError) -> &dyn std::error::Error);
    #[cfg(both)]
    black_box(erase::<MsgError> as fn(&MsgError) -> &dyn std::error::Error);
    #[cfg(both)]
    keep::<std::io::Error>();
    #[cfg(typed)]
    black_box(serde_json::Error::is_io as fn(&JsonError) -> bool);
    #[cfg(typed)]
    black_box(std::mem::drop as fn(serde_json::Error));
    #[cfg(typed)]
    black_box(std::mem::drop as fn(Box<JsonError>));
    #[cfg(stream)]
    black_box(std::io::Error::from as fn(JsonError) -> std::io::Error);
    #[cfg(stream)]
    keep::<std::io::Error>();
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
    #[cfg(boxed)]
    keep::<Box<JsonError>>();
    #[cfg(error)]
    keep::<JsonError>();
    #[cfg(io)]
    keep::<std::io::Error>();
    #[cfg(vec)]
    black_box(std::mem::drop as fn(Vec<std::io::Error>));
    #[cfg(rmp)]
    black_box(erase::<MsgError> as fn(&MsgError) -> &dyn std::error::Error);
    msg::<0>();
    msg::<1>();
    msg::<2>();
    msg::<3>();
    msg::<4>();
    msg::<5>();
    msg::<6>();
    msg::<12>();
}
