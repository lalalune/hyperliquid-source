//! Independent #115 borrowed broadcaster call boundary. MIT.
use action_wire::{
    rmp_signable::Broadcaster,
    user::{BorrowedWrite, ContainerMode, DataMode, DelayedWrite},
};

pub type Status = [u64; 3];

#[repr(C)]
pub struct Serializer<'a> {
    pub sink: &'a mut Sink,
    pub reserved: [u8; 2],
    pub human: bool,
    pub named: bool,
}

pub struct Sink {
    pub bytes: Vec<u8>,
    pub key_result: Write,
    pub child_result: Status,
}

#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Kind {
    Marker,
    Data,
    Ok,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Write(pub Kind, pub u64);

#[inline(never)]
fn key(s: &mut Serializer, name: &'static str) -> Write {
    let result = s.sink.key_result;
    if matches!(result.0, Kind::Ok) {
        BorrowedWrite::Field(DelayedWrite::Key(name)).append(
            &mut s.sink.bytes,
            ContainerMode::Map,
            DataMode::Binary,
        );
    }
    result
}

#[inline(never)]
fn variant(out: &mut Status, b: &Broadcaster, s: &mut Serializer) {
    let data = if s.human {
        DataMode::Hex
    } else {
        DataMode::Binary
    };
    *out = s.sink.child_result;
    if out[0] == (1 << 63) + 4 {
        // The caller already consumed the optional field name.
        DelayedWrite::Broadcaster(*b).append(&mut s.sink.bytes, ContainerMode::Array, data);
    }
}

#[unsafe(no_mangle)]
pub fn broadcaster(out: &mut Status, s: &mut Serializer, b: &Broadcaster) {
    if s.named {
        let Write(k, e) = key(s, "broadcaster");
        if !matches!(k, Kind::Ok) {
            *out = [1 << 63, k as u64, e];
            return;
        }
    }
    variant(out, b, s)
}

// Keep both helper boundaries callable with the borrowed serializer ABI.
pub static KEY: fn(&mut Serializer, &'static str) -> Write = key;
pub static VARIANT: fn(&mut Status, &Broadcaster, &mut Serializer) = variant;
