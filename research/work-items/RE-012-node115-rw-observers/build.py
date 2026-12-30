"""Build the production #115 RW profile factories with the locked observer dependencies."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
SRC = HERE.parents[2] / 'src/net-utils/src'


def build(messages, out, control):
    rows = [json.loads(line) for line in messages.read_text(encoding="utf-8").splitlines()]
    args = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
            '-Ccodegen-units=16', '--cfg', 'feature="profiled-lock"']
    deps = set()
    for key in ('node115_base', 'chrono', 'parking_lot', 'tikv_jemallocator'):
        lib, = (Path(f).resolve(strict=True) for r in rows if r['reason'] == 'compiler-artifact'
                and r['target']['name'] == key for f in r['filenames'] if f.endswith('.rlib'))
        deps.add(lib.parent)
        args.extend(['--extern', key+'='+str(lib)])
    root, = deps
    out.mkdir()
    out = out.resolve()
    args += ['-L', 'dependency='+str(root), '--out-dir', str(out)]
    library = ['--crate-type=rlib', '-Crelocation-model=pic', '-Clinker-plugin-lto']
    subprocess.run(args + library + [str(SRC/'ip_semaphore/observer.rs')], check=True)
    (out/'ip_semaphore').mkdir()
    (out/'rw_lock').mkdir()
    ip = (SRC/'ip_semaphore.rs').read_text(encoding="utf-8")
    (out/'sample.rs').write_text(ip[ip.index('impl profile::Profile {'):ip.index('fn elapsed(')].split('#[inline(always)]')[0], encoding="utf-8")
    rw = (SRC/'rw_lock.rs').read_text(encoding="utf-8")
    (out/'access.rs').write_text(rw[rw.index('#[derive(Debug, Clone, Copy, PartialEq, Eq)]'):
                                       rw.index('/// Parameters passed')], encoding="utf-8")
    profile = (SRC/'ip_semaphore/profile.rs').read_text(encoding="utf-8")
    body = (SRC/'rw_lock/profiles.rs').read_text(encoding="utf-8")
    if control == 'layout':
        fields = profile[profile.index('    pub(crate) acquire:'):profile.index('\n}', profile.index('struct Profile {'))]
        lines = fields.splitlines()
        profile = profile.replace('pub(crate) struct Profile {', '#[repr(C)]\npub(crate) struct Profile {')
        profile = profile.replace(fields, '\n'.join(lines[2:3] + lines[:2] + lines[3:]))
    if control == 'read':
        body = body.replace('if access == Access::Write', 'if access == Access::Read')
    (out/'ip_semaphore/profile.rs').write_text(profile, encoding="utf-8")
    (out/'rw_lock/profiles.rs').write_text(body, encoding="utf-8")
    shutil.copyfile(HERE/'locks.rs', out/'locks.rs')
    subprocess.run(args + library + ['--extern', 'observer='+str(out/'libobserver.rlib'),
                                     str(out/'locks.rs')], check=True)
    subprocess.run(args + ['--crate-name=locksbin', '-L', 'dependency='+str(out),
                           '--extern', 'locks='+str(out/'liblocks.rlib'), '-Clto=thin',
                           '-Crelocation-model=pie', '-Csave-temps', str(HERE/'main.rs')], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('messages', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--control', choices=('layout', 'read'))
    opts = parser.parse_args()
    build(opts.messages, opts.directory, opts.control)
