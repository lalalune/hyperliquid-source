"""Link the split drain with an address-taken itoa formatter. Never run it."""
from pathlib import Path
import runpy
import subprocess

PARENT = Path('research/work-items/RE-012-i3911-writer-drain')
lazy = runpy.run_path(str(PARENT/'lazy/build.py'))
stamp = lazy['STAMP']
join = stamp['JOIN']
work = stamp['WORK']


def build(label, units=7, variant=None, net_target=None):
    # Reuse the lazy build's location rlib and driver source. The report
    # needs --extern itoa, absent from joined/build.py's fixed crate list.
    base = work/'split-file-a'
    out = work/label
    out.mkdir(exist_ok=True)
    report = (base/'report_rows.rs').read_text(encoding="utf-8")
    assert report.count('pub fn retain() {') == report.count('mod cleanup {') == 1
    report = report.replace('pub fn retain() {', 'pub fn retain() { cleanup::numbers::<Delay>();')
    report = report.replace('mod cleanup {', '''mod cleanup {
    #[inline(never)]
    pub fn numbers<T>() {
        std::hint::black_box(itoa::Buffer::format::<u64> as *const ());
    }
''')
    (out/'report_rows.rs').write_text(variant(report) if variant else report, encoding="utf-8")
    net, alloc = (join['SEQ']['WORK']/n/'release/deps' for n in ('net', 'alloc'))

    if net_target:
        net = net_target/'release/deps'

    def compile_unit(name, units, libs, flags, source):
        args = ['rustc', '+1.95.0', '--edition=2021', '--crate-name', name, '-Copt-level=3',
                '-Coverflow-checks=yes', '-Ccodegen-units='+str(units), '-Clink-arg=-Wl,--emit-relocs',
                '--remap-path-prefix', str(source.parent)+'=joined-3911']
        for directory in (net, alloc, out):
            args += ['-L', 'dependency='+str(directory)]
        for lib, path in libs.items():
            args += ['--extern', lib+'='+str(path)]
        subprocess.run(args+flags+[str(source)], check=True)

    libs = {'location': base/'liblocation.rlib'}
    for name in ('node115_base', 'chrono', 'serde', 'serde_json', 'itoa'):
        libs[name], = net.glob('lib'+name+'-*.rlib')
    if net_target:
        # Keep all Rust dependency identities consistent with the new profile.
        source = out/'location.rs'
        source.write_bytes((base/'location.rs').read_bytes())
        compile_unit('location', 2, {k: libs[k] for k in ('node115_base', 'chrono')},
                     ['-Clinker-plugin-lto', '--crate-type=rlib', '--out-dir', str(out)], source)
        libs['location'] = out/'liblocation.rlib'
    compile_unit('report_rows', units, libs, ['-Clinker-plugin-lto', '--crate-type=rlib',
                                         '--out-dir', str(out)], out/'report_rows.rs')
    jemalloc, = alloc.glob('libtikv_jemallocator-*.rlib')
    compile_unit('report_driver', 16, {'report_rows': out/'libreport_rows.rlib',
                                       'tikv_jemallocator': jemalloc},
                 ['-L', 'dependency='+str(out if net_target else base), '-Clto=thin', '-o', str(out/'driver')],
                 base/'report_driver.rs')


if __name__ == '__main__':
    join['SEQ']['libraries']()
    for suffix in ('a', 'b'):
        build('split-number-'+suffix)
