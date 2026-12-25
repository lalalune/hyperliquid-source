"""Assemble the existing shard, tree and DailyLiner projections in a fresh workspace."""
from pathlib import Path
import shutil
import subprocess
import sys

s = Path('research/work-items')
build = Path(sys.argv[1]).resolve()
subprocess.run([sys.executable,'-B',str(s/'RE-009-i3910-shard-placement/route.py'), str(build)],check=True)
units = build/s
rt = units/'RE-009-node115-storage-shard-router-byte-matches'
wr = units/'RE-009-node115-db-router-construction'
br = s/'RE-001-node115-foundation-registration-retry'
dt = s/'RE-001-node115-foundation-daily-liner'
backend = units/br.name
backend.mkdir()
for p in br.glob('*.rs'):
    shutil.copy(p,backend/p.name)
m=(br/'Cargo.toml').read_text().replace('[[bin]]','[lib]').replace('name = "registration-retry"\npath','name = "backend"\npath')
m=m.replace('rand = "=0.8.5"', 'rand = { path = "../../../src/net-utils/vendor/rand-0.8.5" }')
m=m.replace('parking_lot = "=0.12.3"','parking_lot = "=0.12.5"')
(backend/'Cargo.toml').write_text(m)

base='node115-base = { path = "../../../src/node115-base" }'
chrono='chrono = { path = "../../../src/node115-base/vendor/chrono-0.4.38", default-features = false, features = ["now"] }'
cc=units/'calendar'
cc.mkdir()
(cc/'Cargo.toml').write_text("""[package]
name = "calendar"
version = "0.1.0"
edition = "2024"
publish = false

[lib]
path = "calendar.rs"

[dependencies]
anyhow = { path = "../../../src/node115-base/vendor/anyhow-1.0.86" }
"""+base+'\n'+chrono+'\n')
remove='pub fn remove_file_if_exists('+Path('src/node115-base/src/daily_liner.rs').read_text().split('fn remove_file_if_exists(',1)[1].split('\n}',1)[0]+'\n}\n'
(cc/'calendar.rs').write_text((dt/'hourly/calendar.rs').read_text()+'\n#[inline(never)]\n'+remove+"""
#[inline(never)]
pub fn error_drop() -> *const () {
    std::ptr::drop_in_place::<std::io::Error> as *const ()
}
""")
m=(wr/'Cargo.toml').read_text()
m=m.replace('chrono = { version = "=0.4.45", default-features = false, features = ["std"] }',chrono+'\n'+base+"""
backend = { path = "../RE-001-node115-foundation-registration-retry", package = "registration-retry" }
calendar = { path = "../calendar" }""")
(wr/'Cargo.toml').write_text(m)

daily=(dt/'open/driver.rs').read_text().split('fn main()')[0]
hourly=(dt/'hourly/driver.rs').read_text().split('fn main()')[0]
daily=daily.replace('struct DailyLiner','pub struct DailyLiner').replace('fn open_daily(', 'pub fn open_daily(')
daily=daily.replace('use backend::Registration;', 'use backend::Registration; use node115_base::{daily_liner::is_file, liner_date::Hour}; use calendar::remove_file_if_exists; use std::fs;')
# Preserve the source coordinates in the two independently reconstructed drivers.
prefix=daily[:daily.index('\nfn daily(')]
rest=hourly[hourly.index('\nfn daily('):].replace('fn into_hourly(', 'pub fn into_hourly(')
# Position the unwrap at the original line with multi-line declarations reformatted.
prefix=prefix.replace('        Self {\n            registration,\n            stream,\n            directory,\n            date,\n            last_time,\n            hour: None,\n            extra_flush: 0,\n        }','        Self { registration, stream, directory, date, last_time, hour: None, extra_flush: 0 }')
rest=rest[:rest.index('    ///')]+rest[rest.index('    #[inline(never)]'):]
rest=rest.replace('        self.stream = Some(RecordWriter::open(hourly(\n            Day(date),\n            Hour(hour),\n            &self.directory,\n        )));','        self.stream = Some(RecordWriter::open(hourly(Day(date), Hour(hour), &self.directory)));')
rest=rest.replace('        if is_file(&previous_path)\n            && fs::metadata(&previous_path).map_or_else(|_| false, |m| m.len() == 0)\n        {','        if is_file(&previous_path) && fs::metadata(&previous_path).map_or_else(|_| false, |m| m.len() == 0) {')
rest=rest.replace('}\n\nfn hourly(', '}\nfn hourly(').replace('}\n\nimpl DailyLiner', '}\nimpl DailyLiner')
pad=57-(prefix+rest).split('remove_file_if_exists(&previous_path)')[0].count('\n')
assert pad>=0,pad
unit=prefix+'\n'*pad+rest+daily[daily.index('\n#[inline(never)]'):]
assert 'panic!' in unit.splitlines()[26] and 'unwrap' in unit.splitlines()[57]
path=wr/'base/src/daily_liner.rs'
path.parent.mkdir(parents=True)
path.write_text(unit)
text=(wr/'writer.rs').read_text()
text=text[text.index('use node115_db::rocks_db'):]
text='''#![forbid(unsafe_code)]
#[path="base/src/daily_liner.rs"]
pub mod daily_liner;
pub use daily_liner::{DailyLiner as Writer, open_daily};
pub use calendar::error_drop;
pub use node115_base::record_writer::RecordWriter;
'''+text
(wr/'writer.rs').write_text(text)

path=rt/'db/src/db_hub.rs'
text=path.read_text()
text=text.replace('#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '\n')
text=text.replace('BTreeMap<[u32; 4], [u32; N]>','BTreeMap<[u32; N], [u32; 4]>')
text=text.replace('Writer::daily(', 'db_router::open_daily(').replace('.hourly()', '.into_hourly()')
text=text.split('// The target calls')[0]
exercise=(s/'RE-009-node115-pending-tree-release/main.rs').read_text()
exercise=exercise[exercise.index('type Pending'):].replace('fn main() {','fn main() {\n    keep();')
text+=exercise+'''
fn keep() {
    db_router::daily_liner::keep_writer_glue();
    use std::{fs::File, io::{BufWriter, Error, Write}, ptr::drop_in_place};
    black_box(drop_in_place::<db_router::RecordWriter> as *const ());
    black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> _);
    black_box(drop_in_place::<Error> as *const ());
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(db_router::error_drop());
    black_box(db_router::open_daily as *const ());
    black_box(Writer::into_hourly as *const ());
    black_box(route::<4> as *const ());
    black_box(route::<5> as *const ());
    black_box(route::<8> as *const ());
    black_box(route::<14> as *const ());
}
'''
assert 'db: h[' in text.splitlines()[50]
shutil.copy(Path(__file__).with_name('Cargo.lock'),rt/'Cargo.lock')

# Retain the address-taken drops in the writer unit, where the stream and
# its I/O error are disposed on normal and unwind paths.
with (wr/'base/src/daily_liner.rs').open('a') as h:
    h.write("""
#[inline(never)]
pub fn keep_writer_glue() {
    use std::{fs::File, hint::black_box, io::{BufWriter, Error, Write}, ptr::drop_in_place};
    black_box(drop_in_place::<RecordWriter> as *const ());
    black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> _);
    black_box(drop_in_place::<Error> as *const ());
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(calendar::error_drop());
}
""")
path.write_text(text)

# A pool of typed two-byte entries, built directly from all 29 DbKind
# variants. Individual two-byte sequences occur thousands of times.
access=rt/'access.rs'
a=access.read_text().split('pub fn prefix')[0]
a+='static PAIRS: [[u8; 2]; 29] = [\n'+''.join(f'    *DbKind::ALL[{i}].prefix_bytes(),\n' for i in range(29))+'];\n'
a+='static LOOKUP: [&[u8; 2]; 29] = [\n'+''.join(f'    &PAIRS[{i}],\n' for i in range(29))+'];\n'
access.write_text(a + """
pub fn prefix(kind: DbKind) -> Vec<u8> {
    LOOKUP[kind as usize].to_vec()
}
""")
