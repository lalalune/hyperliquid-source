#![forbid(unsafe_code)]

use ext::{Error, ErrorCode};
use std::hint::black_box;
use std::io::{self, Write};

const RAW_TOKEN: &str = "$serde_json::private::RawValue";

pub struct PrettyFormatter<'a> {
    pub current_indent: usize,
    pub has_value: bool,
    pub indent: &'a [u8],
}

pub struct Serializer<W, F> {
    pub writer: W,
    pub formatter: F,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Empty,
    First,
    Rest,
}

pub enum Compound<'a, W: 'a, F: 'a> {
    Map {
        ser: &'a mut Serializer<W, F>,
        state: State,
    },
    RawValue {
        ser: &'a mut Serializer<W, F>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleMode {
    E,
    A,
    D,
}

pub struct OraclePrettyFields {
    pub m: Option<OracleMode>,
    pub n: Option<u64>,
    pub r: Option<String>,
    pub k: Option<bool>,
    pub c: Option<bool>,
}

pub trait Formatter {
    #[inline]
    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"{")
    }
    #[inline]
    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b":")
    }
    #[inline]
    fn write_null<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"null")
    }
    #[inline]
    fn begin_string<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"\"")
    }
    #[inline]
    fn end_string<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"\"")
    }
    #[inline]
    fn end_object_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> Formatter for PrettyFormatter<'a> {
    #[inline]
    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.current_indent += 1;
        self.has_value = false;
        writer.write_all(b"{")
    }
    #[inline]
    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b": ")
    }
    #[inline]
    fn end_object_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }
}

#[inline]
fn format_escaped_str<W: ?Sized + io::Write, F: ?Sized + Formatter>(
    writer: &mut W,
    formatter: &mut F,
    value: &str,
) -> io::Result<()> {
    formatter.begin_string(writer)?;
    format_escaped_str_contents(writer, value)?;
    formatter.end_string(writer)
}

impl<W: io::Write, F: Formatter> Serializer<W, F> {
    #[inline]
    fn serialize_map(&mut self, len: Option<usize>) -> Result<Compound<'_, W, F>, Error> {
        self.formatter.begin_object(&mut self.writer).map_err(Error::io)?;
        if len == Some(0) {
            self.formatter.end_object_value(&mut self.writer).map_err(Error::io)?;
            Ok(Compound::Map {
                ser: self,
                state: State::Empty,
            })
        } else {
            Ok(Compound::Map {
                ser: self,
                state: State::First,
            })
        }
    }

    #[inline]
    fn serialize_struct(&mut self, _name: &'static str, len: usize) -> Result<Compound<'_, W, F>, Error> {
        self.serialize_map(Some(len))
    }

    #[inline]
    fn serialize_none(&mut self) -> Result<(), Error> {
        self.formatter.write_null(&mut self.writer).map_err(Error::io)
    }

    #[inline]
    fn serialize_str(&mut self, value: &str) -> Result<(), Error> {
        format_escaped_str(&mut self.writer, &mut self.formatter, value).map_err(Error::io)
    }
}

pub trait SerValue {
    fn ser<W: io::Write, F: Formatter>(&self, ser: &mut Serializer<W, F>) -> Result<(), Error>;
}

impl SerValue for OracleMode {
    #[inline(never)]
    fn ser<W: io::Write, F: Formatter>(&self, ser: &mut Serializer<W, F>) -> Result<(), Error> {
        let s = match self {
            OracleMode::E => "e",
            OracleMode::A => "a",
            OracleMode::D => "d",
        };
        ser.serialize_str(s)?;
        if black_box(false) {
            return Err(Error::syntax(ErrorCode::EofWhileParsingValue, 0, 0));
        }
        Ok(())
    }
}

impl<T: SerValue> SerValue for Option<T> {
    #[inline(always)]
    fn ser<W: io::Write, F: Formatter>(&self, ser: &mut Serializer<W, F>) -> Result<(), Error> {
        match self {
            Some(v) => v.ser(ser),
            None => ser.serialize_none(),
        }
    }
}

impl SerValue for String {
    #[inline]
    fn ser<W: io::Write, F: Formatter>(&self, ser: &mut Serializer<W, F>) -> Result<(), Error> {
        ser.serialize_str(self.as_str())
    }
}

#[inline(never)]
pub fn serialize_key<W: io::Write, F: Formatter>(
    comp: &mut Compound<'_, W, F>,
    key: &str,
) -> Result<(), Error> {
    match comp {
        Compound::Map { ser, state } => {
            if *state == State::First {
                ser.writer.write_all(b"\n").map_err(Error::io)?;
            } else {
                ser.writer.write_all(b",\n").map_err(Error::io)?;
            }
            *state = State::Rest;
            format_escaped_str(&mut ser.writer, &mut ser.formatter, key).map_err(Error::io)
        }
        Compound::RawValue { .. } => unreachable!(),
    }
}

#[inline(never)]
pub fn format_escaped_str_contents<W: ?Sized + io::Write>(
    writer: &mut W,
    value: &str,
) -> io::Result<()> {
    writer.write_all(value.as_bytes())
}

#[inline(never)]
fn serialize_entry_opt_u64(
    comp: &mut Compound<'_, &mut Vec<u8>, PrettyFormatter<'_>>,
    key: &str,
    value: &Option<u64>,
) -> Result<(), Error> {
    serialize_key(comp, key)?;
    let ser = match comp {
        Compound::Map { ser, .. } => &mut **ser,
        Compound::RawValue { .. } => unreachable!(),
    };
    ser.formatter.begin_object_value(&mut ser.writer).map_err(Error::io)?;
    match value {
        Some(v) => {
            let s = v.to_string();
            ser.writer.write_all(s.as_bytes()).map_err(Error::io)?;
        }
        None => {
            ser.serialize_none()?;
        }
    }
    ser.formatter.end_object_value(&mut ser.writer).map_err(Error::io)
}

#[inline(never)]
pub fn serialize_entry_opt_bool(
    comp: &mut Compound<'_, &mut Vec<u8>, PrettyFormatter<'_>>,
    key: &str,
    value: &Option<bool>,
) -> Result<(), Error> {
    serialize_key(comp, key)?;
    let ser = match comp {
        Compound::Map { ser, .. } => &mut **ser,
        Compound::RawValue { .. } => unreachable!(),
    };
    ser.formatter.begin_object_value(&mut ser.writer).map_err(Error::io)?;
    match value {
        Some(true) => ser.writer.write_all(b"true").map_err(Error::io)?,
        Some(false) => ser.writer.write_all(b"false").map_err(Error::io)?,
        None => ser.serialize_none()?,
    }
    ser.formatter.end_object_value(&mut ser.writer).map_err(Error::io)
}

#[inline(never)]
pub fn compound_end(comp: Compound<'_, &mut Vec<u8>, PrettyFormatter<'_>>) -> Result<(), Error> {
    if let Compound::Map { ser, state } = comp {
        if state != State::Empty {
            ser.formatter.current_indent -= 1;
            if ser.formatter.has_value {
                ser.writer.write_all(b"\n").map_err(Error::io)?;
                for _ in 0..ser.formatter.current_indent {
                    ser.writer.write_all(ser.formatter.indent).map_err(Error::io)?;
                }
            }
            ser.writer.write_all(b"}").map_err(Error::io)?;
        }
    }
    Ok(())
}

impl<'a, W: io::Write, F: Formatter> Compound<'a, W, F> {
    #[inline]
    fn serialize_value<T: SerValue>(&mut self, value: &T) -> Result<(), Error> {
        match self {
            Compound::Map { ser, .. } => {
                ser.formatter.begin_object_value(&mut ser.writer).map_err(Error::io)?;
                value.ser(ser)?;
                ser.formatter.end_object_value(&mut ser.writer).map_err(Error::io)
            }
            Compound::RawValue { .. } => unreachable!(),
        }
    }

    #[inline]
    fn serialize_entry_generic<T: SerValue>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        serialize_key(self, key)?;
        self.serialize_value(value)
    }

    #[inline]
    fn serialize_field_generic<T: SerValue>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        match self {
            Compound::Map { .. } => self.serialize_entry_generic(key, value),
            Compound::RawValue { ser } => {
                if key == RAW_TOKEN {
                    ser.serialize_str(key)
                } else {
                    Err(Error::syntax(ErrorCode::ExpectedSomeValue, 0, 0))
                }
            }
        }
    }
}

#[inline]
fn ser_field_opt_u64(
    comp: &mut Compound<'_, &mut Vec<u8>, PrettyFormatter<'_>>,
    key: &'static str,
    val: &Option<u64>,
) -> Result<(), Error> {
    match comp {
        Compound::Map { .. } => serialize_entry_opt_u64(comp, key, val),
        Compound::RawValue { ser } => {
            if key == RAW_TOKEN {
                ser.serialize_str(key)
            } else {
                Err(Error::syntax(ErrorCode::ExpectedSomeValue, 0, 0))
            }
        }
    }
}

#[inline]
fn ser_field_opt_bool(
    comp: &mut Compound<'_, &mut Vec<u8>, PrettyFormatter<'_>>,
    key: &'static str,
    val: &Option<bool>,
) -> Result<(), Error> {
    match comp {
        Compound::Map { .. } => serialize_entry_opt_bool(comp, key, val),
        Compound::RawValue { ser } => {
            if key == RAW_TOKEN {
                ser.serialize_str(key)
            } else {
                Err(Error::syntax(ErrorCode::ExpectedSomeValue, 0, 0))
            }
        }
    }
}

#[inline(never)]
pub fn oracle_pretty_ser_46b4230(
    val: &OraclePrettyFields,
    ser: &mut Serializer<&mut Vec<u8>, PrettyFormatter<'_>>,
) -> Result<(), Error> {
    let mut state = ser.serialize_struct("OraclePrettyFields", 5)?;
    state.serialize_field_generic("m", &val.m)?;
    ser_field_opt_u64(&mut state, "n", &val.n)?;
    state.serialize_field_generic("r", &val.r)?;
    ser_field_opt_bool(&mut state, "k", &val.k)?;
    match &mut state {
        Compound::Map { .. } => serialize_entry_opt_bool(&mut state, "c", &val.c)?,
        Compound::RawValue { ser } => {
            if "c" == RAW_TOKEN {
                ser.serialize_str("c")?
            } else {
                return Err(Error::syntax(ErrorCode::ExpectedSomeValue, 0, 0));
            }
        }
    }
    compound_end(state)
}

#[cfg(not(test))]
fn main() {
    let mut buf = Vec::new();
    let mut ser = Serializer {
        writer: &mut buf,
        formatter: PrettyFormatter {
            current_indent: 0,
            has_value: false,
            indent: b"  ",
        },
    };
    let t = black_box(OraclePrettyFields {
        m: Some(OracleMode::E),
        n: Some(42),
        r: Some(String::from("hi")),
        k: Some(true),
        c: Some(false),
    });
    let _ = black_box(oracle_pretty_ser_46b4230(&t, &mut ser));
    let f1: fn(&OracleMode, &mut Serializer<&'static mut Vec<u8>, PrettyFormatter<'static>>) -> Result<(), Error> = OracleMode::ser;
    let f2: fn(&mut Compound<'_, &mut Vec<u8>, PrettyFormatter<'_>>, &str, &Option<bool>) -> Result<(), Error> = serialize_entry_opt_bool;
    let f3: fn(&mut Compound<'_, &'static mut Vec<u8>, PrettyFormatter<'static>>, &str) -> Result<(), Error> = serialize_key;
    let f4: fn(&mut Vec<u8>, &str) -> io::Result<()> = format_escaped_str_contents;
    let f5: fn(Compound<'_, &mut Vec<u8>, PrettyFormatter<'_>>) -> Result<(), Error> = compound_end;
    black_box((f1, f2, f3, f4, f5));
    let mut comp = Compound::Map {
        ser: &mut ser,
        state: State::First,
    };
    let key: &str = black_box("arbitrary_key");
    let _ = black_box(serialize_entry_opt_u64(&mut comp, key, black_box(&t.n)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(val: &OraclePrettyFields, indent: usize) -> (String, usize, bool) {
        let mut buf = Vec::new();
        let mut ser = Serializer {
            writer: &mut buf,
            formatter: PrettyFormatter {
                current_indent: indent,
                has_value: false,
                indent: b"  ",
            },
        };
        oracle_pretty_ser_46b4230(val, &mut ser).expect("serialize ok");
        let end_indent = ser.formatter.current_indent;
        let has_val = ser.formatter.has_value;
        (String::from_utf8(buf).expect("utf8"), end_indent, has_val)
    }

    #[test]
    fn all_some_fields() {
        let val = OraclePrettyFields {
            m: Some(OracleMode::E),
            n: Some(42),
            r: Some(String::from("oracle")),
            k: Some(true),
            c: Some(false),
        };
        let (out, indent, has_val) = render(&val, 0);
        assert_eq!(out, "{\n\"m\": \"e\",\n\"n\": 42,\n\"r\": \"oracle\",\n\"k\": true,\n\"c\": false\n}");
        assert_eq!(indent, 0);
        assert!(has_val);
    }

    #[test]
    fn all_none_fields() {
        let val = OraclePrettyFields {
            m: None,
            n: None,
            r: None,
            k: None,
            c: None,
        };
        let (out, indent, _) = render(&val, 0);
        assert_eq!(out, "{\n\"m\": null,\n\"n\": null,\n\"r\": null,\n\"k\": null,\n\"c\": null\n}");
        assert_eq!(indent, 0);
    }

    #[test]
    fn oracle_mode_variants() {
        for (mode, tok) in [(OracleMode::E, "\"e\""), (OracleMode::A, "\"a\""), (OracleMode::D, "\"d\"")] {
            let val = OraclePrettyFields {
                m: Some(mode),
                n: None,
                r: None,
                k: None,
                c: None,
            };
            let (out, _, _) = render(&val, 0);
            assert!(out.contains(&format!("\"m\": {tok}")));
        }
    }

    #[test]
    fn preserves_nonzero_indent() {
        let val = OraclePrettyFields {
            m: Some(OracleMode::A),
            n: Some(0),
            r: Some(String::new()),
            k: Some(false),
            c: Some(true),
        };
        let (out, indent, _) = render(&val, 2);
        assert_eq!(indent, 2);
        assert!(out.ends_with("\n    }"));
    }

    #[test]
    fn raw_value_rejects_field_key() {
        let mut buf = Vec::new();
        let mut ser = Serializer {
            writer: &mut buf,
            formatter: PrettyFormatter {
                current_indent: 0,
                has_value: false,
                indent: b"  ",
            },
        };
        let mut comp = Compound::RawValue { ser: &mut ser };
        let err = comp.serialize_field_generic("r", &None::<String>).unwrap_err();
        assert!(matches!(err.0.code, ErrorCode::ExpectedSomeValue));
        assert_eq!((err.0.line, err.0.column), (0, 0));
    }
}
