"""Model a known-empty pretty array in the temporary borrowed writer."""
import sys
from pathlib import Path

p = Path(sys.argv[1]) / "ser.rs"
mode = sys.argv[2]
assert mode in ("ordinary", "separate")
s = p.read_text()
i = s.index('        tri!(self', s.index('fn serialize_seq(self, len:'))
j = s.index('            Ok(Compound', i)
start = '''        let level = self.formatter.level();
        let wr = &mut *self.writer;
        self.formatter.begin_array(wr).map_err(Error::io)?;
        if len == Some(0) {
            self.formatter.finish_empty(wr, level).map_err(Error::io)?;
'''
if mode == "separate":
    start = start.replace("        let wr = &mut *self.writer;\n", "")
    start = start.replace("(wr", "(&mut *self.writer")
s = s[:i] + start + s[j:]
for method in ("begin_array_value", "end_array"):
    s = s.replace(method + "(&mut ser.writer", method + "(&mut *ser.writer")
head = '''
    /// Prior depth for an empty sequence.
    #[inline(always)]
    fn level(&self) -> usize {0}
    /// Complete a known empty array.
    #[inline(always)]
    fn finish_empty<W: ?Sized + io::Write>(&mut self, writer: &mut W, level: usize) -> io::Result<()> {
'''
i = s.index('{', s.index('pub trait Formatter')) + 1
s = s[:i] + head + '''        let _ = level;
        self.end_array(writer)
    }
''' + s[i:]
i = s.index('{', s.index("impl<'a> Formatter for PrettyFormatter")) + 1
s = s[:i] + head.replace('usize {0}', 'usize {self.current_indent}') + '''        self.current_indent = level;
        writer.write_all(b"]")
    }
''' + s[i:]
p.write_text(s)
