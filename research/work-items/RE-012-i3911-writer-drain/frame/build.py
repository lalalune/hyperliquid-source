"""Compile-only writer variants on the locked joined libraries."""
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
JOIN = runpy.run_path(str(HERE.parent/'joined/build.py'))
WORK = Path.cwd()/'work/frame-3911'


def event(report, plain=False):
    # Keep the same data types, hash drain, rotation and output algorithms.
    old = (HERE.parent/'joined/event.rs').read_text(encoding="utf-8")
    assert report.count(old) == 1 and report.count('impl Serialize for Table') == 1
    report = report[:report.index('impl Serialize for Table')]
    code = (HERE/'event.rs').read_text(encoding="utf-8")
    if plain:
        code = code[:code.index('        struct Pairs')] + '        serializer.collect_seq(entries)\n    }\n}\n'
    report = report.replace(old, code)
    return report.replace('pub fn retain() {', 'pub fn retain() { output::retain_error();')


def tests(work=WORK):
    out = work/'a'
    deps = JOIN['SEQ']['WORK']/'net/release/deps'
    source = work/'cases.rs'
    source.write_text((out/'report_rows.rs').read_text(encoding="utf-8")+'\n'+(HERE/'cases.rs').read_text(encoding="utf-8"), encoding="utf-8")
    args = ['rustc', '+1.95.0', '--edition=2021', '--test', '-Copt-level=3', '-Clto=thin',
            '-Coverflow-checks=yes', '-L', 'dependency='+str(deps),
            '--extern', 'location='+str(out/'liblocation.rlib')]
    for lib in ('serde', 'serde_json', 'node115_base', 'chrono'):
        rlib, = deps.glob('lib'+lib+'-*.rlib')
        args += ['--extern', lib+'='+str(rlib)]
    subprocess.run(args+[str(source), '-o', str(work/'cases')], check=True)
    subprocess.run([str(work/'cases'), '--test-threads=1'], check=True)


if __name__ == '__main__':
    JOIN['SEQ']['libraries']()
    for label in ('a', 'b', 'pic', 'plain'):
        JOIN['build'](label, WORK, lambda s: event(s, label == 'plain'), pie=label != 'pic')
    tests()
