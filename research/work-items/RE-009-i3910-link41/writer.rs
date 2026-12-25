#![forbid(unsafe_code)]

use rmp::encode::{write_bin_len, ValueWriteError};
use rmp::Marker;
use rmp_serde::{encode::Error, Serializer};
use serde::Serializer as _;
use std::hint::black_box;

type Length<W> = fn(&mut W, u32) -> Result<Marker, ValueWriteError<std::io::Error>>;

#[inline(never)]
fn borrowed(s: &mut Serializer<&mut Vec<u8>>, input: &[u8]) -> Result<(), Error> {
    s.serialize_bytes(input)
}

#[inline(never)]
fn owned(s: &mut Serializer<Vec<u8>>, input: &[u8]) -> Result<(), Error> {
    s.serialize_bytes(input)
}

fn main() {
    black_box(write_bin_len::<Vec<u8>> as Length<Vec<u8>>);
    black_box(write_bin_len::<&'static mut Vec<u8>> as Length<&'static mut Vec<u8>>);
    black_box(borrowed as fn(&mut Serializer<&mut Vec<u8>>, &[u8]) -> _);
    black_box(owned as fn(&mut Serializer<Vec<u8>>, &[u8]) -> _);
}
