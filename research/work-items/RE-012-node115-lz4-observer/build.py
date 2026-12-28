"""Compile the #115 LZ4 observer insertion with and without the recovered field order."""
import argparse
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
SRC = HERE.parents[2] / 'src/net-utils/src'


def build(messages, directory, control):
    rows = [json.loads(line) for line in messages.read_text(encoding="utf-8").splitlines()]
    args = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
            '-Ccodegen-units=16', '--cfg', 'feature="tcp-reports"']
    deps = set()
    for key in ('node115_base', 'chrono', 'parking_lot', 'rand', 'tikv_jemallocator',
                'net_utils', 'global_constants'):
        lib, = (Path(f).resolve(strict=True) for r in rows if r['reason'] == 'compiler-artifact'
                and r['target']['name'] == key for f in r['filenames'] if f.endswith('.rlib'))
        deps.add(lib.parent)
        args.extend(['--extern', key+'='+str(lib)])
    root, = deps
    directory.mkdir()
    directory = directory.resolve()
    args += ['-L', 'dependency='+str(root), '--out-dir', str(directory)]
    # Preserve the external calls to the shared draw, constructor and update.
    ip = (SRC/'ip_semaphore.rs').read_text(encoding="utf-8")
    draw = ip[ip.index('    #[inline(never)]\n    pub fn sample_one_in'):
              ip.index('    // 0x154ce40 compares')]
    (directory/'observer.rs').write_text((SRC/'ip_semaphore/observer.rs').read_text(encoding="utf-8") + '\n' + draw, encoding="utf-8")
    library = ['--crate-type=rlib', '-Crelocation-model=pic', '-Clinker-plugin-lto']
    subprocess.run(args + library + [str(directory/'observer.rs')], check=True)

    stream = (SRC/'tcp/asynchronous.rs').read_text(encoding="utf-8")
    start = stream.index('#[derive(Clone)]\nstruct Compression {')
    counter = stream[start:stream.index('#[cfg(all(target_os', start)]
    methods = stream[stream.index('    fn record(&self, raw:'):stream.index('/// Individual atomic totals.')]
    (directory/'compression.rs').write_text(counter+'impl Compression {\n'+methods, encoding="utf-8")
    timing = (SRC/'tcp/lz4_stats.rs').read_text(encoding="utf-8")
    if control:
        # Keep the caller coordinates unchanged while changing one operation.
        if control == 'port':
            timing = timing.replace('self.0 == other.0 && self.1 == other.1',
                                    'self.1 == other.1 && self.0 == other.0')
        else:
            timing = timing.replace('.with_sampling()\n                .with_secondary(0.5)',
                                    '.with_secondary(0.5)\n                .with_sampling()')
    if timing.splitlines()[67].index('record(') != 17:
        raise ValueError('LZ4 call site moved')
    (directory/'lz4_stats.rs').write_text(timing, encoding="utf-8")
    (directory/'lz4.rs').write_text((HERE/'lz4.rs').read_text(encoding="utf-8"), encoding="utf-8")
    subprocess.run(args + library + ['--extern', 'observer='+str(directory/'libobserver.rlib'),
                                     '--remap-path-prefix='+str(directory)+'=net_utils/src/tcp',
                                     str(directory/'lz4.rs')], check=True)
    subprocess.run(args + ['--crate-name=lz4bin', '-L', 'dependency='+str(directory),
                           '--extern', 'lz4='+str(directory/'liblz4.rlib'), '-Clto=thin',
                           '-Crelocation-model=pie', '-Csave-temps', str(HERE/'main.rs')], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('messages', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--control', choices=('port', 'threshold'))
    opts = parser.parse_args()
    build(opts.messages, opts.directory, opts.control)
