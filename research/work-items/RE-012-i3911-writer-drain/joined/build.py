"""Compile the actual delay drain and JSON sequence together. No driver is run."""
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent
SEQ = runpy.run_path(str(PARENT/'sequence/build.py'))
WORK = Path.cwd()/'work/joined-3911'


def sources():
    location = (PARENT/'location/src/lib.rs').read_text(encoding="utf-8")
    key = PARENT.parent/'RE-012-i3911-delay-table/location/src/lib.rs'
    stream = (key.read_text(encoding="utf-8") + '\n' + (HERE/'stream.rs').read_text(encoding="utf-8")
              + location[location.index('pub mod inner'):])
    drain = (PARENT/'src/lib.rs').read_text(encoding="utf-8").split('#[cfg(test)]')[0]
    drain = (drain[:drain.index('#[inline(never)]\nfn write(')]
             + (HERE/'event.rs').read_text(encoding="utf-8")
             + drain[drain.index('#[inline(never)]\npub fn drain'):])
    drain = drain.replace('pub total:', 'pub total_seconds:').replace('pub max:', 'pub max_seconds:')
    drain = drain.replace('pub gate: [u64; 4]', 'pub gate: node115_base::cadence::FlushGate')
    drain = drain.replace('tick(&mut state.gate, &now())', 'state.gate.tick(&now())')
    drain = drain.replace('std::num::NonZeroI32', 'chrono::NaiveDate')
    drain = drain.replace('pub fn retain() {', '''pub fn retain() {
    std::hint::black_box(<Stamp as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const ());''')
    seq = SEQ['report']()
    seq = (seq[seq.index('use std::collections::btree_map;'):seq.index('pub struct WriterDelay')]
           + seq[seq.index('impl Serialize for WriterDelay'):])
    seq = seq.replace('struct DelayReport(L1Map<String, WriterDelay>);', '')
    seq = seq.replace('WriterDelay', 'Delay').replace('DelayReport', 'Table')
    seq = seq.replace('match &self.0', 'match self').replace('L1Map::', 'Table::')
    assert 'collect_seq(entries)' in seq and 'black_box(None)' not in stream
    return stream, drain + seq


def build(label, work=WORK, variant=None, pie=False, units=16, stream_variant=None, driver_variant=None):
    out = work/label
    out.mkdir(parents=True, exist_ok=True)
    deps, alloc = (SEQ['WORK']/name/'release/deps' for name in ('net', 'alloc'))
    stream, report = sources()

    if stream_variant:
        stream = stream_variant(stream)
    if variant:
        report = variant(report)
    if label == 'direct':
        stream = stream[:stream.index('fn daily(day:')] + stream[stream.index('pub mod inner'):]
        stream = stream.replace('Some((day, Some(hour), hourly(Day(day), Hour(hour), &l.dir)))',
                                'let dir = l.dir.as_str(); Some((day, Some(hour), format!("{dir}/hourly/{}/{}", Day(day), Hour(hour))))')
        stream = stream.replace('Some((day, None, daily(Day(day), &l.dir)))',
                                'let dir = l.dir.as_str(); Some((day, None, format!("{dir}/{}", Day(day))))')
        assert stream.count('let dir = l.dir.as_str()') == 2

    def compile_unit(name, source, units, extern, binary=False):
        path = out/(name+'.rs')
        path.write_text(source, encoding="utf-8")
        args = ['rustc', '+1.95.0', '--edition=2021', '--crate-name', name, '-Copt-level=3',
                '-Coverflow-checks=yes', '-Ccodegen-units='+str(units), '-Clink-arg=-Wl,--emit-relocs']
        args += ['--remap-path-prefix', str(out)+'=joined-3911']
        for directory in (deps, alloc, out):
            args += ['-L', 'dependency='+str(directory)]
        for lib in extern:
            if lib in ('location', 'report_rows'):
                rlib = out/('lib'+lib+'.rlib')
            else:
                root = alloc if lib == 'tikv_jemallocator' else deps
                rlib, = root.glob('lib'+lib+'-*.rlib')
            args += ['--extern', lib+'='+str(rlib)]
        if pie and name == 'report_rows':
            args += ['-Crelocation-model=pie']
        if binary:
            args += ['-Clto=thin', '-o', str(out/'driver')]
        else:
            args += ['-Clinker-plugin-lto', '--crate-type=rlib', '--out-dir', str(out)]
        subprocess.run(args+[str(path)], check=True)

    compile_unit('location', stream, 2, ['node115_base', 'chrono'])
    compile_unit('report_rows', report, units, ['node115_base', 'chrono', 'serde', 'serde_json', 'location'])
    driver = (PARENT/'src/main.rs').read_text(encoding="utf-8")
    if driver_variant:
        driver = driver_variant(driver)
    compile_unit('report_driver', driver, 16,
                 ['report_rows', 'tikv_jemallocator'], True)


if __name__ == '__main__':
    SEQ['libraries']()
    for label in ('a', 'b', 'direct'):
        build(label)
