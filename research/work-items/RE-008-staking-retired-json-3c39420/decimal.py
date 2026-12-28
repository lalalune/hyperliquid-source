"""Specialize only the decimal writer in a disposable serde_json source tree."""
from pathlib import Path
import sys

path = Path(sys.argv[1]) / "ser.rs"
s = path.read_text(encoding="utf-8")
a = s.index("    #[inline(always)]\n    fn serialize_u64(")
b = s.index("    fn serialize_u128", a)
# Like the pretty-cash profile, outline the built-in unsigned formatter.
# This probe instantiates only &mut Vec<u8>, whose write_all never returns Err.
if sys.argv[2] == "vec":
    method = """    #[inline(always)]
    fn serialize_u64(self, value: u64) -> Result<()> {
        #[inline(never)]
        fn decimal<W: io::Write + ?Sized>(buffer: &mut W, number: u64) {
            CompactFormatter.write_u64(buffer, number).expect("writing decimal to Vec")
        }
        decimal(&mut *self.writer, value);
        Ok(())
    }

"""
else:
    assert sys.argv[2] == "fallible"
    method = """    #[inline(always)]
    fn serialize_u64(self, value: u64) -> Result<()> {
        #[inline(never)]
        fn decimal<W: io::Write + ?Sized>(buffer: &mut W, number: u64) -> Result<()> {
            CompactFormatter.write_u64(buffer, number).map_err(Error::io)
        }
        decimal(&mut *self.writer, value)
    }

"""
path.write_text(s[:a] + method + s[b:], encoding="utf-8")
