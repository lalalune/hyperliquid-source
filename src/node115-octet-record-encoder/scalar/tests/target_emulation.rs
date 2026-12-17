//! This package is a byte-identical snapshot of `node115-varint-buffer-writer`, so it
//! replays the same node #115 rows for 0x5822910.

extern crate node115_octet_varint_buffer_writer as node115_varint_buffer_writer;

#[path = "../../../node115-varint-buffer-writer/tests/target_emulation.rs"]
mod target_emulation;
