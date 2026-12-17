#![forbid(unsafe_code)]
use std::{
    fs::File,
    io::{BufWriter, Write},
};

#[path = "../../../src/node115-base/src/cadence.rs"]
mod cadence;
pub use cadence::FlushGate;

// Instantiate the buffered write in the same dependency as the gate.
pub fn write(writer: &mut BufWriter<File>, record: &[u8]) -> std::io::Result<()> {
    writer.write_all(record)
}
