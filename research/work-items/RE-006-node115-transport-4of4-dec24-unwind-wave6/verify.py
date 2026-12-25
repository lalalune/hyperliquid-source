#!/usr/bin/env python3
"""Unwind records of the TCP report writers, the two rate-bucket loaders and the local semaphore entry of node #115.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
import importlib.util
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WI, ROOT = closure.WI, closure.ROOT
WINDOWS = {
    0x2d4e520: 'report-writers', 0x476f4a0: 'report-writers', 0x476f710: 'report-writers', 0x476f920: 'report-writers',
    0x4784130: 'rate-buckets', 0x477dea0: 'tracker-load', 0x476fb90: 'local-semaphore'}
LINES = WI / 'RE-012-node115-report-lines'


def writers(out, env):
    """The build of RE-012-node115-report-vectors: the stream sources compiled in one crate, where the file opener is
    private, and the writers with their addresses taken, which keeps the return slot. The dependencies come from the
    vendored reports harness of data wave 1 in place of the registry."""
    spec = importlib.util.spec_from_file_location('report_lines_build', LINES / 'build.py')
    lines = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lines)
    deps = closure.cargo(WI / 'RE-006-node115-transport-4of4-dec24-data-wave1/harness/tcp-reports', out / 'target', env)
    probe = out / 'probe'
    probe.mkdir()
    (probe / 'bodies.rs').write_text(lines.bodies())
    # Modules that daily_liner.rs and record_writer.rs name since that packet was written.
    text, old = (LINES / 'stream.rs').read_text(), 'pub use source_base::{'
    closure.require(text.count(old) == 1, 'one re-export in stream.rs')
    text = text.replace(old, old + 'latency_ema_projection, limited_display, time_producer, ')
    text = text.replace('include!("../../../src/node115-base/src/liner.rs")', 'include!("liner.rs")')
    (probe / 'stream.rs').write_text(text.replace('../../../src/', f'{ROOT}/src/'))
    # Liner::flush has since got an #[inline], which compiles it in the unit of its caller. In #115 it is in the unit
    # that takes the address of the io::Error destructor, and passes that destructor a pointer.
    text, old = (ROOT / 'src/node115-base/src/liner.rs').read_text(), '    #[inline]\n    pub(crate) fn flush('
    closure.require(text.count(old) == 1, 'one Liner::flush')
    (probe / 'liner.rs').write_text(text.replace(old, '    pub(crate) fn flush('))

    def externs(*names):
        for name in names:
            lib, = deps.glob(f'lib{name}-*.rlib')
            yield f"--extern={'source_base' if name == 'node115_base' else name}={lib}"
    rustc = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16',
             f'-Ldependency={deps}', f'--out-dir={probe}']
    closure.run([*rustc, '--crate-name=stream', '--crate-type=rlib', '-Clinker-plugin-lto', probe / 'stream.rs',
                 *externs('node115_base', 'anyhow', 'chrono')], env)
    closure.run([*rustc, '--crate-name=line', '-Clto=thin', '-Csave-temps',
                 '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', LINES / 'line.rs',
                 f'--extern=node115_base={probe}/libstream.rlib',
                 *externs('chrono', 'serde', 'serde_json', 'tikv_jemallocator', 'net_utils')],
                dict(env, REPORT_BODIES=str(probe / 'bodies.rs')))
    return [probe]


def packet(name):
    """The harness of an earlier packet with its flags."""
    return lambda out, env: [closure.cargo(WI / name / 'harness', out / 'target',
                                           dict(env, RUSTFLAGS='-Csave-temps -Awarnings'))]


def semaphore(out, env):
    """local_semaphore() of src/net-utils/src/ip_semaphore.rs in a crate of its own. In the whole module today it calls its
    B-tree insertion, which #115 has inline."""
    root = out / 'probe'
    shutil.copytree(HERE / 'harness/local-semaphore', root)
    (root / 'Cargo.toml').write_text((root / 'Cargo.toml').read_text().replace('@ROOT@', str(ROOT)))
    text = (ROOT / 'src/net-utils/src/ip_semaphore.rs').read_text()
    start = text.index('#[inline(never)]\npub(crate) fn local_semaphore<')
    (root / 'src/window.rs').write_text(text[start:text.index('\n}\n', start) + 3])
    return [closure.cargo(root, out / 'target', dict(env, RUSTFLAGS='-Csave-temps'))]


HARNESSES = {'report-writers': writers, 'rate-buckets': packet('RE-012-i3911-rate-buckets-new-4784130'),
             'tracker-load': packet('RE-012-i3911-rate-buckets-tracker-load-477dea0'), 'local-semaphore': semaphore}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'transport', WINDOWS, HARNESSES))
