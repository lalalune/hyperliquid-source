"""Compile the file side of the delay report. Never run the drivers."""
import json
from pathlib import Path
import runpy
import subprocess

PARENT = Path('research/work-items/RE-012-i3911-writer-drain')
unified = runpy.run_path(str(PARENT/'unified/build.py'))
integer = unified['seconds']['integer']
work = integer['work']
base = work/'split-unified-a'


def sources(retain=True, separate=True, stream=True, direct=True):
    rows = (base/'report_rows.rs').read_text(encoding="utf-8")
    location = (base/'location.rs').read_text(encoding="utf-8")
    start = rows.index('    #[inline(never)]\n    fn write_record(')
    end = rows.index('use output::write;', start)
    record = rows[start:end].replace('fn write_record', 'pub fn write_record')
    record = record.replace('writer(&mut w.0)', 'w.0.writer()')
    rows = rows[:start] + rows[end:]
    start = rows.index('                use std::io::Write;')
    end = rows.index('\n            }', start)
    rows = rows[:start] + '                w.0.flush();' + rows[end:]
    start = rows.index('#[inline(never)]\nfn writer(')
    rows = rows[:start] + rows[rows.index('use std::collections::btree_map;', start):]
    location = location.replace('#[inline(always)]\n        pub fn writer',
                                '#[inline]\n        pub fn writer')
    location = location.replace('#[inline]\n        pub(crate) fn flush', 'pub fn flush')
    location = location.replace('    let gate =', '    inner::retain();\n    let gate =')
    roots = """
    #[inline(never)]
    pub fn retain() {
        use std::{hint::black_box, io::{Error, Write}, ptr::drop_in_place};
        black_box(Liner::flush as *const ());
        black_box(Liner::writer as *const ());
        black_box(<BufWriter<File> as Write>::flush as *const ());
        black_box(drop_in_place::<Error> as *const ());
        black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    }
"""
    if not retain:
        start = roots.index('        black_box(Liner::flush')
        end = roots.index('        black_box(drop_in_place::<Error>')
        roots = roots[:start] + roots[end:]
        roots = roots.replace('Error, Write', 'Error')
    if separate:
        roots += '\n    use super::{Stamp, Writer};\n' + record
        location += '\npub use inner::write_record;\n'
    else:
        location += record
    marker = '    // Both replacement paths'
    location = location.replace(marker, roots + '\n' + marker)
    if stream:
        # Use a local specialization so the base archive cannot supply its
        # separately compiled BufWriter<File>::write_all_cold.
        adapter = """
    #[repr(transparent)]
    #[derive(Debug)]
    pub struct Stream(File);

    impl std::io::Write for Stream {
        #[inline(always)]
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(buf)
        }

        #[inline(always)]
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }
"""
        location = location.replace('BufWriter<File>', 'BufWriter<Stream>')
        location = location.replace('1024, file)', '1024, Stream(file))')
        marker = '    use std::io::BufWriter;'
        location = location.replace(marker, marker + '\n' + adapter)
        if direct:
            location = location.replace('    inner::retain();', '    io_roots();\n    inner::retain();')
            location += """
#[inline(never)]
pub fn io_roots() {
    std::hint::black_box(<inner::Stream as std::io::Write>::write_all as *const ());
}
"""
    return rows, location


def connected(*, string=True, result=True):
    rows, location = sources()
    start = location.index('    use super::{Stamp, Writer};')
    end = location.index('    // Both replacement paths', start)
    append = """
    impl Liner {
        pub fn append(&mut self, record: &[u8]) {
            use std::io::Write;
            if let Err(error) = self.writer().write_all(record) {
                drop(error);
            }
        }
    }
"""
    location = location[:start] + append + location[end:]
    location = location.replace('pub use inner::write_record;', '')
    record = """
#[inline(never)]
fn write_record(w: &mut Writer, time: &Stamp, record: &[u8]) {
    w.0.append(record);
    if w.1.tick(time) {
        w.0.flush();
    }
}
"""
    rows = rows.replace('use output::write;', record + 'use output::write;')
    if string:
        rows = rows.replace('pub fn retain() {', """pub fn retain() {
    std::hint::black_box(serde_json::to_string::<Event> as *const ());
   """)
    if result:
        rows = rows.replace('pub fn numbers<T>() {', """pub fn numbers<T>() {
        std::hint::black_box(
            std::ptr::drop_in_place::<Result<Vec<u8>, serde_json::Error>> as *const ());""")
    # A partially constructed stream has no flush obligation. Install Drop
    # on the object containing the gate, after the lazy period read.
    rows = rows.replace('w.1.tick(time)', 'w.0.gate.tick(time)')
    rows = rows.replace('pub fn retain() {', '''pub fn retain() {
    location::io_roots();
    location::inner::retain();''')
    location = location.replace('pub inner::Liner, pub node115_base::cadence::FlushGate',
                                'pub inner::Liner')
    location = location.replace('        path: String,',
                                '        path: String,\n        pub gate: node115_base::cadence::FlushGate,')
    start = location.index('        #[must_use]')
    location = location[:start] + location[location.index('        /// Reuse', start):]
    start = location.index('#[inline(never)]\npub fn open')
    location = location[:start] + 'pub use inner::open;' + location[location.index('\n}', start)+2:]
    constructor = """
    use super::Writer;
    use node115_base::cadence::{FlushGate, PERIOD};
    const _: () = {
        assert!(size_of::<Writer>() == 80);
        assert!(std::mem::offset_of!(Liner, path) == 0);
        assert!(std::mem::offset_of!(Liner, writer) == 24);
        assert!(std::mem::offset_of!(Liner, gate) == 56);
        assert!(std::mem::offset_of!(FlushGate, last) == 8);
    };

    #[inline(never)]
    pub fn open(path: String) -> Writer {
        node115_base::record_writer::ensure_dirs(&path).unwrap();
        Writer(Liner {
            writer: None,
            path,
            gate: FlushGate { interval: *PERIOD, last: None },
        })
    }
"""
    location = location.replace('pub mod inner {', 'pub mod inner {' + constructor)
    return rows, location


def ordered_base(net, out, prepare_dirs=None):
    """Recompile the locked base crate with the ordered UTC gate in the scratch tree."""
    src = Path('src/node115-base/src').resolve()
    deps = net/'release/deps'
    fingerprint, = (deps.parent/'.fingerprint').glob('node115-base-*/lib-node115_base.json')
    args = ['rustc', '+1.95.0', '--edition=2024', '--crate-name', 'node115_base',
            '--crate-type=rlib', '-Copt-level=3', '-Ccodegen-units=16', '-Coverflow-checks=yes',
            '-Clinker-plugin-lto', '-L', 'dependency='+str(deps), '--out-dir', str(out)]
    args += ['--remap-path-prefix', str(out)+'=base-3911']
    for _, name, _, _ in json.loads(fingerprint.read_bytes())['deps']:
        lib, = deps.glob('lib'+name+'-*.rlib')
        args += ['--extern', name+'='+str(lib)]
    for f in src.iterdir():
        if prepare_dirs and f.name == 'record_writer.rs':
            continue
        if f.name in ('lib.rs', 'cadence.rs'):
            continue
        target = out/f.name
        if not target.exists():
            target.symlink_to(f)
        assert target.resolve() == f
    (out/'lib.rs').write_bytes((src/'lib.rs').read_bytes())
    c = (src/'cadence.rs').read_text(encoding="utf-8")
    start = c.index('    pub fn tick(')
    end = c.index('#[cfg(test)]', start)
    gate = """    #[inline(never)]
    pub fn tick(&mut self, now: &NaiveDateTime) -> bool {
        use crate::time::Sample;
        #[inline(always)]
        fn passed(now: Sample, interval: f64, previous: Sample) -> bool {
            previous + interval < now
        }
        let due = match self.last {
            None => true,
            Some(_) => passed(Sample(*now), self.interval, Sample(self.last.unwrap())),
        };
        if due {
            self.last = Some(*now);
        }
        due
    }
}
"""
    c = c[:start] + gate + c[end:]
    c = c.replace('use chrono::{NaiveDateTime, TimeDelta};',
                  'use chrono::NaiveDateTime;\n#[cfg(test)]\nuse chrono::TimeDelta;')
    c = c.replace('    interval: f64,\n    last: Option<NaiveDateTime>,',
                  '    pub interval: f64,\n    pub last: Option<NaiveDateTime>,')
    (out/'cadence.rs').write_text(c, encoding="utf-8")
    if prepare_dirs:
        prepare_dirs(src, out)
    subprocess.run(args+[str(out/'lib.rs')], check=True)
    return out/'libnode115_base.rlib'


def build(label, net, *, prepare_dirs=None, driver_flags=(), **options):
    out = work/('split-drop-'+label)
    out.mkdir(exist_ok=True)
    rows, location = (connected if label.startswith('report-') else sources)(**options)
    report = label.startswith('report-')
    if report:
        # Reuse the MIT Foundation period probe, without its driver or allocator.
        rate = (PARENT.parent/'RE-001-node115-foundation-stream-period/main.rs').read_text(encoding="utf-8")
        body = rate[rate.index('static PERIOD:'):rate.index('fn main()')]
        (out/'rate.rs').write_text('use std::sync::LazyLock;\npub ' + body, encoding="utf-8")
        location = location.replace('use node115_base::cadence::{FlushGate, PERIOD};',
                                    'use node115_base::cadence::FlushGate;\n    use rate::PERIOD;')
    (out/'location.rs').write_text(location, encoding="utf-8")
    (out/'report_rows.rs').write_text(rows, encoding="utf-8")
    deps = net/'release/deps'
    alloc = integer['join']['SEQ']['WORK']/'alloc/release/deps'
    libs = {'location': out/'liblocation.rlib', 'report_rows': out/'libreport_rows.rlib'}
    for name in ('node115_base', 'chrono', 'serde', 'serde_json', 'itoa', 'tikv_jemallocator'):
        directory = alloc if name == 'tikv_jemallocator' else deps
        libs[name], = directory.glob('lib'+name+'-*.rlib')
    units_to_link = []
    location_deps = ['node115_base', 'chrono']
    if report:
        libs['node115_base'] = ordered_base(net, out, prepare_dirs)
        libs['rate'] = out/'librate.rlib'
        units_to_link.append(('rate', 1, []))
        location_deps.append('rate')
    for name, units, needs in units_to_link + [
            ('location', 2, location_deps),
            ('report_rows', 7, ['location', 'node115_base', 'chrono', 'serde', 'serde_json', 'itoa']),
            ('report_driver', 16, ['report_rows', 'tikv_jemallocator'])]:
        driver = name == 'report_driver'
        source = (work/'split-file-a' if driver else out)/(name+'.rs')
        args = ['rustc', '+1.95.0', '--edition=2021', '--crate-name', name, '-Copt-level=3',
                '-Coverflow-checks=yes', '-Ccodegen-units='+str(units), '-Clink-arg=-Wl,--emit-relocs',
                '--remap-path-prefix', str(source.parent)+'=joined-3911']
        for directory in (deps, alloc, out):
            args += ['-L', 'dependency='+str(directory)]
        for lib in needs:
            args += ['--extern', lib+'='+str(libs[lib])]
        if driver:
            args += ['-Clto=thin', *driver_flags, '-o', str(out/'driver')]
        else:
            args += ['-Clinker-plugin-lto', '--crate-type=rlib', '--out-dir', str(out)]
        subprocess.run(args+[str(source)], check=True)


if __name__ == '__main__':
    net = unified['seconds']['single_unit']()
    for suffix in ('a', 'b'):
        build(suffix, net)
    build('file', net, stream=False)
    build('buffered', net, direct=False)
    build('unretained', net, stream=False, retain=False)
    build('moved', net, stream=False, separate=False)

    for suffix in ('a', 'b'):
        build('report-'+suffix, net)
    build('report-no-string', net, string=False)
    build('report-no-result', net, result=False)

    out = work/'split-drop-report-a'
    deps = net/'release/deps'
    # Standalone tests of the same gate and the locked base Sample implementation.
    harness = out/'ordered_tests.rs'
    harness.write_text('pub use node115_base::time;\npub mod cadence;\n', encoding="utf-8")
    args = ['rustc', '+1.95.0', '--edition=2024', '--test', '-Copt-level=3',
            '-Coverflow-checks=yes', '-L', 'dependency='+str(deps)]
    for name in ('node115_base', 'chrono'):
        lib, = deps.glob('lib'+name+'-*.rlib')
        args += ['--extern', name+'='+str(lib)]
    subprocess.run(args+[str(harness), '-o', str(out/'ordered_tests')], check=True)
    subprocess.run([str(out/'ordered_tests'), '--test-threads=1'], check=True)
