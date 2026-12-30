"""Keep the JSON error paths live while linking both halves of the delay frame."""
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
seconds = runpy.run_path(str(HERE.parent/'seconds/build.py'))


def roots(report, *, result=True, error=True):
    source = seconds['counts'](report)
    a, b = 'pub fn numbers<T>() {', 'pub fn retain() {'
    assert source.count(a) == source.count(b) == 1
    if result:
        source = source.replace(a, a + """
        std::hint::black_box(
            std::ptr::drop_in_place::<Result<String, serde_json::Error>> as *const ());""")
    if error:
        source = source.replace(b, b + ' encoding::retain_error();') + """
mod encoding {
    #[inline(never)]
    pub fn retain_error() {
        std::hint::black_box(std::ptr::drop_in_place::<serde_json::Error> as *const ());
    }
}
"""
    return source


if __name__ == '__main__':
    target = seconds['single_unit']()
    build = seconds['integer']['build']
    for suffix in ('a', 'b'):
        build('split-unified-'+suffix, 7, roots, target)
    build('split-unified-no-error', 7, lambda s: roots(s, error=False), target)
    build('split-unified-no-result', 7, lambda s: roots(s, result=False), target)

    # Only execute tests of the independently compiled Rust report.
    import subprocess
    out = Path('work/stamp-3911/split-unified-a')
    deps = target/'release/deps'
    cases = (HERE.parent/'frame/cases.rs').read_text(encoding="utf-8")
    for literal in ['0.75', '0.5']:
        token = '_seconds: '+literal+','
        assert cases.count(token) == 1
        cases = cases.replace(token, '_seconds: Seconds('+literal+'),')
    src = out/'tests.rs'
    src.write_text((out/'report_rows.rs').read_text(encoding="utf-8") + '\n' + cases +
                   '\n' + (HERE.parent/'seconds/cases.rs').read_text(encoding="utf-8"), encoding="utf-8")
    args = ['rustc', '+1.95.0', '--edition=2021', '--test', '-Copt-level=3',
            '-Coverflow-checks=yes', '-L', 'dependency='+str(deps),
            '--extern', 'location='+str(out/'liblocation.rlib')]
    for lib in ('serde', 'serde_json', 'node115_base', 'chrono', 'itoa'):
        rlib, = deps.glob('lib'+lib+'-*.rlib')
        args += ['--extern', lib+'='+str(rlib)]
    subprocess.run(args+[str(src), '-o', str(out/'tests')], check=True)
    subprocess.run([str(out/'tests'), '--test-threads=1'], check=True)
