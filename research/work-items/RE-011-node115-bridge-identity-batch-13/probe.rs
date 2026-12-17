use bridge::tracker_field::{UintField, UintWriter};
use rmp::{encode::ValueWriteError, Marker};
use rmp_serde::encode::Error;

#[repr(C)]
struct Writer {
    prefix: [u8; 11],
    mode: u8,
}

unsafe extern "Rust" {
    safe fn write_key(w: &mut Writer, key: &str) -> Result<(), ValueWriteError>;
    safe fn write_integer(w: &mut Writer, n: u64) -> Result<Marker, ValueWriteError>;
}

impl UintWriter for Writer {
    type Marker = Marker;
    type WriteError = ValueWriteError;
    type FieldError = Error;

    fn mode(&self) -> u8 {
        self.mode
    }
    fn write_key(&mut self, name: &'static str) -> Result<(), ValueWriteError> {
        key(self, name)
    }
    fn write_uint(&mut self, n: u64) -> Result<Marker, ValueWriteError> {
        uint(self, n)
    }
}

#[inline(never)]
fn pruned(w: &mut Writer, n: u64) -> Result<(), Error> {
    UintField::LastPrunedDepositBlockNumber.write(w, n)
}

#[no_mangle]
fn caller(w: &mut Writer, n: u64) -> Result<(), Error> {
    pruned(w, n)
}

#[no_mangle]
fn balance(w: &mut Writer, n: u64) -> Result<(), Error> {
    UintField::Balance.write(w, n)
}

#[inline(never)]
fn key(w: &mut Writer, name: &str) -> Result<(), ValueWriteError> {
    write_key(w, name)
}

#[inline(never)]
fn uint(w: &mut Writer, value: u64) -> Result<Marker, ValueWriteError> {
    write_integer(w, value)
}
