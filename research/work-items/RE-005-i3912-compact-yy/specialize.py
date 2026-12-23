"""Adapt only the staged MIT serde, serde_core and serde_json sources."""
from pathlib import Path
import sys

out = Path(sys.argv[1])
p = out/'serde/src/private/ser.rs'
s = p.read_text()
a = s.index('tri!(map.serialize_entry(self.tag, self.variant_name));', s.index('    fn serialize_newtype_variant<T>'))
b = s.index('map.end()', a) + len('map.end()')
s = s[:a] + """#[inline(never)]
        fn tag<M: SerializeMap>(map: &mut M, key: &str, value: &str) -> Result<(), M::Error> {
            map.serialize_entry(key, value)
        }
        tri!(tag(&mut map, self.tag, self.variant_name));
        map.last_entry(inner_variant, inner_value)""" + s[b:]
p.write_text(s)

p = out/'core/src/ser/mod.rs'
s = p.read_text().replace('    fn serialize_entry<K, V>', '    #[inline(always)]\n    fn serialize_entry<K, V>', 1)
a = s.index('    /// Finish serializing a map.')
s = s[:a] + """    /// Serialize the last item then close.
    #[inline(always)]
    fn last_entry<K: ?Sized + Serialize, V: ?Sized + Serialize>(
        mut self, k: &K, v: &V
    ) -> Result<Self::Ok, Self::Error> where Self: Sized {
        tri!(self.serialize_entry(k, v));
        self.end()
    }
""" + s[a:]
a = s.index('\n}', s.index('pub trait SerializeStructVariant'))
s = s[:a] + """
    /// Infallible compact Vec writer only.
    fn close(&mut self) -> Self::Ok { unreachable!() }""" + s[a:]
p.write_text(s)

p = out/'json/src/ser.rs'
s = p.read_text()
a = s.index('    #[inline(always)]\n    fn serialize_key<T>')
b = s.index('    #[inline(always)]\n    fn serialize_value', a)
key = s[a:b].replace('fn serialize_key', 'fn ordinary_key')
# Keep the line numbers of both raw-value diagnostics in the copied library.
last = """    #[inline(always)]
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<()> {
        self.ordinary_key(key)
    }

    #[inline(always)]
    fn last_entry<K: ?Sized + Serialize, V: ?Sized + Serialize>(
        mut self, key: &K, value: &V,
    ) -> Result<()> {
        // Nothing reads state after the final key.
        match &mut self {
            Compound::Map { ser, state } => {
                tri!(ser.formatter.begin_object_key(&mut ser.writer, *state == State::First)
                    .map_err(Error::io));
                tri!(key.serialize(MapKeySerializer { ser: *ser }));
                tri!(ser.formatter.end_object_key(&mut ser.writer).map_err(Error::io));
                tri!(ser.formatter.begin_object_value(&mut ser.writer).map_err(Error::io));
                tri!(value.serialize(&mut **ser));
                tri!(ser.formatter.end_object_value(&mut ser.writer).map_err(Error::io));
                ser.formatter.end_object(&mut ser.writer).map_err(Error::io)
            }
            #[cfg(feature = "raw_value")]
            Compound::RawValue { .. } => unreachable!(),
        }
    }

"""
assert last.count('\n') == key.count('\n')
s = s[:a] + last + s[b:] + """
impl<W: ProbeOutput, F: Formatter> Compound<'_, W, F> {
""" + key + "}\n"
a = s.index('\n}', s.index("impl<'a, W, F> ser::SerializeStructVariant"))
s = s[:a] + """
    #[inline(never)]
    fn close(&mut self) {
        match self {
            Compound::Map { ser, state } => {
                let ser = &mut **ser;
                if *state != State::Empty {
                    ser.writer.write_all(b"}").unwrap();
                }
                ser.writer.write_all(b"}").unwrap();
            }
            _ => unreachable!(),
        }
    }""" + s[a:]
p.write_text(s)
