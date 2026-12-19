"""Build a synthetic lock observer and reject a draw moved under the guard."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
SRC = HERE.parents[2] / 'src/net-utils/src'


def run(messages, out):
    out.mkdir()
    out = out.resolve()
    args = ['rustc', '+1.95.0', '--edition=2024', '-Clto=thin', '-Copt-level=2', '--cfg', 'feature="profiled-lock"']
    rows = [json.loads(s) for s in messages.read_text().splitlines()]
    paths = set()
    for key in ('node115_base', 'chrono', 'parking_lot', 'tokio', 'rand', 'node115_packed_word_step'):
        lib, = (Path(f).resolve(strict=True) for r in rows if r['reason'] == 'compiler-artifact'
                and r['target']['name'] == key for f in r['filenames'] if f.endswith('.rlib'))
        paths.add(lib.parent)
        args.extend(['--extern', key+'='+str(lib)])
    root, = paths
    args += ['-L', 'dependency='+str(root), '--out-dir', str(out), str(out/'order.rs')]
    for module in ('ip_semaphore', 'rw_lock'):
        shutil.copytree(SRC/module, out/module)
    shutil.copyfile(HERE/'order.rs', out/'order.rs')
    shutil.copyfile(SRC/'ip_semaphore.rs', out/'ip_semaphore.rs')
    # Since 92ba9612c0 ip_semaphore.rs keys its registry through
    # crate::rate_limiter::canonical_rate_limit_ip. Compile that module
    # unchanged beside the copy so the module tree resolves.
    if 'crate::rate_limiter::' in (SRC/'ip_semaphore.rs').read_text():
        shutil.copyfile(SRC/'rate_limiter.rs', out/'rate_limiter.rs')
        probe = (out/'order.rs').read_text()
        if probe.count('mod ip_semaphore;\n') != 1:
            raise ValueError('probe module list changed')
        (out/'order.rs').write_text(probe.replace('mod ip_semaphore;\n',
                                                  'mod ip_semaphore;\nmod rate_limiter;\n'))
    body = (SRC/'rw_lock.rs').read_text()
    if body.count('crate::ip_semaphore::sample_one_in') != 3:
        raise ValueError('draw sites changed')
    body = body.replace('crate::ip_semaphore::sample_one_in', 'crate::draw')
    body += """
impl<T> ProfiledRwLock<T> {
    pub(crate) fn exclusive_available(&self) -> bool { self.inner.try_write().is_some() }
}
"""
    (out/'rw_lock.rs').write_text(body)
    subprocess.run(args, check=True)
    subprocess.run([out/'order'], check=True)
    start = body.index('            drop(guard);')
    stop = body.index('            #[cfg', start+len('            drop(guard);\n')+1)
    moved = body[:start] + body[body.index('\n', start)+1:stop] + '            drop(guard);\n' + body[stop:]
    (out/'rw_lock.rs').write_text(moved)
    subprocess.run(args + ['--crate-name=under_guard'], check=True)
    control = subprocess.run([out/'under_guard'], text=True, capture_output=True)
    if not control.returncode or 'draw while held' not in control.stderr:
        raise ValueError('guard control did not reject a premature draw')
    print('negative control rejected a read draw while held')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('messages', type=Path)
    parser.add_argument('out', type=Path)
    opts = parser.parse_args()
    run(opts.messages, opts.out)
