"""Separate the seconds serializer in the report link. Never execute the driver."""
from pathlib import Path
import os
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
integer = runpy.run_path(str(HERE.parent/'integer/build.py'))


def seconds(report):
    assert report.count('_seconds: f64,') == 2
    return report.replace('_seconds: f64,', '_seconds: Seconds,') + """
#[repr(transparent)]
pub struct Seconds(pub f64);

impl Serialize for Seconds {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
"""


def newtype(report):
    body = seconds(report)
    assert body.count('self.0.serialize(s)') == 1
    return body.replace('self.0.serialize(s)', 's.serialize_newtype_struct("Seconds", &self.0)')


def counts(report):
    # Keep a second integer sequence serializer reachable in the numeric unit.
    body = newtype(report)
    key = 'pub fn numbers<T>() {'
    assert body.count(key) == 1
    return body.replace(key, key + """
        std::hint::black_box(
            <Vec<u64> as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>>
            as *const ());
""")


def single_unit():
    target = Path('work/seconds-3911/net').resolve()
    seq = integer['join']['SEQ']
    subprocess.run(['cargo', '+1.95.0', 'build', *seq['COMMON'],
                    '--config', 'profile.release.package.zmij.codegen-units=1',
                    '--manifest-path', str(seq['NET']/'Cargo.toml'),
                    '--features', 'tcp-reports,profiled-lock,tokio-permits,serde_json/raw_value',
                    '--target-dir', str(target)],
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO='thin',
                            CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',
                            CARGO_PROFILE_RELEASE_PANIC='unwind',
                            CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true'), check=True)
    return target


def tests():
    out = Path('work/stamp-3911/split-newtype-a')
    deps = Path('work/seconds-3911/net/release/deps')
    source = out/'tests.rs'
    source.write_text((out/'report_rows.rs').read_text(encoding="utf-8") + '\n' + (HERE/'cases.rs').read_text(encoding="utf-8"), encoding="utf-8")
    args = ['rustc', '+1.95.0', '--edition=2021', '--test', '-Copt-level=3', '-Clto=thin',
            '-Coverflow-checks=yes', '-L', 'dependency='+str(deps),
            '--extern', 'location='+str(out/'liblocation.rlib')]
    for lib in ('serde', 'serde_json', 'node115_base', 'chrono', 'itoa'):
        rlib, = deps.glob('lib'+lib+'-*.rlib')
        args += ['--extern', lib+'='+str(rlib)]
    subprocess.run(args+[str(source), '-o', str(out/'tests')], check=True)
    subprocess.run([str(out/'tests'), '--test-threads=1'], check=True)


if __name__ == '__main__':
    integer['join']['SEQ']['libraries']()
    for suffix in ('a', 'b'):
        integer['build']('split-seconds-'+suffix, units=8, variant=seconds)
    integer['build']('split-unwrapped', units=8)

    target = single_unit()
    integer['build']('split-direct', units=8, variant=seconds, net_target=target)
    for suffix in ('a', 'b'):
        integer['build']('split-newtype-'+suffix, units=8, variant=newtype, net_target=target)
    integer['build']('split-no-counts', units=7, variant=newtype, net_target=target)
    for suffix in ('a', 'b'):
        integer['build']('split-counts-'+suffix, units=7, variant=counts, net_target=target)
    tests()
