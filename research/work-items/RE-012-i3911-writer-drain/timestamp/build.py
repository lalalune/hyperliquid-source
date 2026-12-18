"""Direct NaiveDateTime serialization in the PIC writer. Drivers are compile only."""
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
FRAME = runpy.run_path(str(HERE.parent/'frame/build.py'))
JOIN = FRAME['JOIN']
WORK = Path.cwd()/'work/stamp-3911'


def direct(report, retain=False):
    source = FRAME['event'](report)
    source = source[:source.index('struct Time')] + source[source.index('use node115_base::time::utc_now'):]
    source = source.replace('&Time(&self.0)', '&self.0')
    root = '    std::hint::black_box(<Stamp as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const ());'
    assert source.count(root) == 1 and source.count('pair.serialize_element(&self.0)') == 1
    return source if retain else source.replace(root, '')


def split(report):
    # Group the drain and record writer together, with JSON framing in output.
    s = direct(report)
    start = s.index('#[inline(never)]\nfn write(')
    a = s.index('use output::write_record;')
    b = s.index('    #[inline(never)]\n    pub(super) fn write_record')
    c = s.index('}\nimpl Serialize for Table', b)
    write = s[start:a].replace('fn write(', 'pub(super) fn write(')
    record = s[b:c].replace('pub(super) fn write_record', 'fn write_record')
    module = s[a:b].replace('use output::write_record;', 'use output::write;')
    front = s[:start].replace('pub fn retain() {', 'pub fn retain() { cleanup::retain_json();')
    front += """mod cleanup {
    #[inline(never)]
    pub fn retain_json() {
        std::hint::black_box(std::ptr::drop_in_place::<serde_json::Error> as *const ());
    }
}
"""
    return front + record + module + write + s[c:]


if __name__ == '__main__':
    JOIN['SEQ']['libraries']()
    for label in ('a', 'b', 'retain', 'eight'):
        JOIN['build'](label, WORK, lambda s: direct(s, label == 'retain'),
                      units=8 if label == 'eight' else 7)
    for label in ('split-a', 'split-b'):
        JOIN['build'](label, WORK, split, units=7)
    FRAME['tests'](WORK)
