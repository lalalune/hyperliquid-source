#!/usr/bin/env python3
"""Stage the bounded serde_json experiment without modifying the vendored input."""
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[4]
SOURCE = ROOT / 'src/node-runtime/vendor/serde_json-1.0.154'
DESTINATION = ROOT / 'work/serde-json-nonce-noinline'
if DESTINATION.exists():
    raise SystemExit(f'{DESTINATION} already exists; use a fresh ignored staging directory')
shutil.copytree(SOURCE, DESTINATION)
path = DESTINATION / 'src/ser.rs'
text = path.read_text()

def replace_once(old, new):
    global text
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f'expected one staging match, found {count}: {old[:80]!r}')
    text = text.replace(old, new)

replace_once(
    '    #[inline]\n    fn serialize_u64(self, value: u64) -> Result<()> {',
    '    #[inline(never)]\n    fn serialize_u64(self, value: u64) -> Result<()> {',
)
replace_once(
    '    #[inline]\n    fn serialize_key<T>(&mut self, key: &T) -> Result<()>',
    '    #[inline(never)]\n    fn serialize_key<T>(&mut self, key: &T) -> Result<()>',
)
replace_once(
    "impl<'a, W, F> ser::SerializeStruct for Compound<'a, W, F>\nwhere\n    W: io::Write,\n    F: Formatter,\n{\n    type Ok = ();\n    type Error = Error;\n\n    #[inline]\n    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<()>",
    "impl<'a, W, F> ser::SerializeStruct for Compound<'a, W, F>\nwhere\n    W: io::Write,\n    F: Formatter,\n{\n    type Ok = ();\n    type Error = Error;\n\n    #[inline(never)]\n    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<()>",
)
replace_once(
    """                tri!(value.serialize(&mut **ser));
                ser.formatter
                    .end_object_value(&mut ser.writer)
                    .map_err(Error::io)
            }
            #[cfg(feature = "arbitrary_precision")]
            Compound::Number { .. } => unreachable!(),
            #[cfg(feature = "raw_value")]
            Compound::RawValue { .. } => unreachable!(),
""",
    """                tri!(value.serialize(&mut **ser));
                ser.formatter
                    .end_object_value(&mut ser.writer)
                    .map_err(Error::io)
            }
            _ => unreachable!(),
""",
)
replace_once(
    """            #[cfg(feature = "arbitrary_precision")]
            Compound::Number { ser, .. } => {
                if key == crate::number::TOKEN {
                    value.serialize(NumberStrEmitter(ser))
                } else {
                    Err(invalid_number())
                }
            }
            #[cfg(feature = "raw_value")]
            Compound::RawValue { ser, .. } => {
                if key == crate::raw::TOKEN {
                    value.serialize(RawValueStrEmitter(ser))
                } else {
                    Err(invalid_raw_value())
                }
            }
""",
    """            #[cfg(feature = "arbitrary_precision")]
            #[cfg(feature = "raw_value")]
            // Bounded non-Map behavior observed at 0x4718d40.
            _ => Err(invalid_raw_value()),
""",
)
replace_once(
    """impl<'a, W, F> ser::SerializeStruct for Compound<'a, W, F>
""",
    """/// Independently modeled constant-key nonce field helper.
#[inline(never)]
pub fn serialize_nonce_field<W: io::Write, F: Formatter>(
    compound: &mut Compound<'_, W, F>,
    value: &u64,
) -> Result<()> {
    match compound {
        Compound::Map { .. } => ser::SerializeMap::serialize_entry(compound, "nonce", value),
        _ => Err(invalid_raw_value()),
    }
}

impl<'a, W, F> ser::SerializeStruct for Compound<'a, W, F>
""",
)
path.write_text(text)
print(DESTINATION)
