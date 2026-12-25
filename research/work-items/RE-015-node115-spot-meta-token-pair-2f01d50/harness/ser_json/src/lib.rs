//! Minimal clean-room `#![forbid(unsafe_code)]` compact JSON array formatter
//! modeling node #115 FDE `0x2f01d50..0x2f01e1d` (205 B, `LSDA = None`).

#![forbid(unsafe_code)]

use ser_core::{Serialize, SerializeSeq, SerializeTuple, Serializer};
use std::io;

#[derive(Debug)]
pub struct Error(pub Box<ErrorImpl>);

#[derive(Debug)]
pub struct ErrorImpl {
    pub code: u64,
    pub line: usize,
    pub col: usize,
}

#[cold]
#[inline(never)]
fn make_io_err(_e: io::Error) -> Error {
    Error(Box::new(ErrorImpl {
        code: 1,
        line: 0,
        col: 0,
    }))
}

pub trait U64Write: io::Write {
    fn write_u64_num(&mut self, value: u64);
}

static DEC_DIGITS_LUT: &[u8; 200] = b"\
    0001020304050607080910111213141516171819\
    2021222324252627282930313233343536373839\
    4041424344454647484950515253545556575859\
    6061626364656667686970717273747576777879\
    8081828384858687888990919293949596979899";

#[inline(never)]
pub fn write_u64_vec<T: Into<u64>>(buf: &mut Vec<u8>, value: T) {
    let mut n: u64 = value.into();
    let mut tmp = [0u8; 20];
    let mut pos = 20usize;
    while n >= 100 {
        let d = ((n % 100) * 2) as usize;
        n /= 100;
        pos -= 2;
        tmp[pos] = DEC_DIGITS_LUT[d];
        tmp[pos + 1] = DEC_DIGITS_LUT[d + 1];
    }
    if n < 10 {
        pos -= 1;
        tmp[pos] = b'0' + (n as u8);
    } else {
        let d = (n * 2) as usize;
        pos -= 2;
        tmp[pos] = DEC_DIGITS_LUT[d];
        tmp[pos + 1] = DEC_DIGITS_LUT[d + 1];
    }
    buf.extend_from_slice(&tmp[pos..]);
}

impl U64Write for Vec<u8> {
    #[inline(always)]
    fn write_u64_num(&mut self, value: u64) {
        write_u64_vec(self, value);
    }
}

impl<W: U64Write + ?Sized> U64Write for &mut W {
    #[inline(always)]
    fn write_u64_num(&mut self, value: u64) {
        (**self).write_u64_num(value);
    }
}

pub trait Formatter {
    #[inline(always)]
    fn write_u64<W: ?Sized + U64Write>(&mut self, writer: &mut W, value: u64) -> io::Result<()> {
        writer.write_u64_num(value);
        Ok(())
    }

    #[inline(always)]
    fn begin_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"[")
    }

    #[inline(always)]
    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b",")
        }
    }

    #[inline(always)]
    fn end_array_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"]")
    }
}

pub struct CompactFormatter;
impl Formatter for CompactFormatter {}

pub struct JsonSerializer<W, F = CompactFormatter> {
    pub writer: W,
    pub formatter: F,
}

pub struct Compound<'a, W: 'a, F: 'a> {
    ser: &'a mut JsonSerializer<W, F>,
    state: State,
}

#[derive(Eq, PartialEq)]
enum State {
    Empty,
    First,
    Rest,
}

impl<'a, W: U64Write, F: Formatter> Serializer for &'a mut JsonSerializer<W, F> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Compound<'a, W, F>;
    type SerializeTuple = Compound<'a, W, F>;

    #[inline(always)]
    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        self.formatter
            .begin_array(&mut self.writer)
            .map_err(make_io_err)?;
        if len == Some(0) {
            Ok(Compound {
                ser: self,
                state: State::Empty,
            })
        } else {
            Ok(Compound {
                ser: self,
                state: State::First,
            })
        }
    }

    #[inline(always)]
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Error> {
        self.serialize_seq(Some(len))
    }

    #[inline(always)]
    fn serialize_u64(self, v: u64) -> Result<(), Error> {
        self.formatter
            .write_u64(&mut self.writer, v)
            .map_err(make_io_err)
    }
}

impl<'a, W: U64Write, F: Formatter> SerializeSeq for Compound<'a, W, F> {
    type Ok = ();
    type Error = Error;

    #[inline(always)]
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        self.ser
            .formatter
            .begin_array_value(&mut self.ser.writer, self.state == State::First)
            .map_err(make_io_err)?;
        self.state = State::Rest;
        value.serialize(&mut *self.ser)?;
        self.ser
            .formatter
            .end_array_value(&mut self.ser.writer)
            .map_err(make_io_err)
    }

    #[inline(always)]
    fn end(self) -> Result<(), Error> {
        self.ser
            .formatter
            .end_array(&mut self.ser.writer)
            .map_err(make_io_err)
    }
}

impl<'a, W: U64Write, F: Formatter> SerializeTuple for Compound<'a, W, F> {
    type Ok = ();
    type Error = Error;

    #[inline(always)]
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        SerializeSeq::serialize_element(self, value)
    }

    #[inline(always)]
    fn end(self) -> Result<(), Error> {
        SerializeSeq::end(self)
    }
}
