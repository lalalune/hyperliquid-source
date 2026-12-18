"""Compile the split timestamp link with a direct lazy writer. Do not run it."""
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
STAMP = runpy.run_path(str(HERE.parent/'timestamp/build.py'))


def access(source, control=False):
    attr = '#[inline]\n        pub fn writer('
    assert source.count(attr) == 1
    source = source.replace(attr, attr.replace('inline', 'inline(always)'))
    start = source.index('            writer.get_or_insert_with(|| {')
    end = source.index('\n        }', start)
    body = source[source.index('                let file', start):source.index('            })', start)]
    indented = ''.join('    '+line for line in body.splitlines(True))
    if control:
        access = """            if writer.is_none() {
                *writer = Some({
""" + indented + """                });
            }
            writer.as_mut().unwrap()"""
    else:
        access = """            match writer {
                Some(w) => w,
                None => writer.insert({
""" + indented + """                }),
            }"""
    return source[:start] + access + source[end:]


def buffers(source):
    return source.replace('fn main() {', """fn main() {
    use std::{fs::File, hint::black_box, io::{BufWriter, Error}, ptr::drop_in_place};
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(drop_in_place::<Error> as *const ());
    black_box(drop_in_place::<BufWriter<File>> as *const ());""")


if __name__ == '__main__':
    join = STAMP['JOIN']
    join['SEQ']['libraries']()
    for label in ('split-lazy-a', 'split-lazy-b', 'split-assign'):
        join['build'](label, STAMP['WORK'], STAMP['split'], units=7,
                      stream_variant=lambda s: access(s, label == 'split-assign'))

    for label in ('split-file-a', 'split-file-b'):
        join['build'](label, STAMP['WORK'], STAMP['split'], units=7,
                      stream_variant=access, driver_variant=buffers)
