"""Run from the repository root. Only evidence in this directory is read on replay."""
from hashlib import sha256
from pathlib import Path
import json
import os
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
import elftools

packet = Path(__file__).resolve().parent
root = packet.parents[2]
work = root / 'work/i3922-step2-a'
work.mkdir(parents=True, exist_ok=True)
os.chdir(root)
os.environ.update(CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1', RUSTUP_AUTO_INSTALL='0',
                  PYTHONDONTWRITEBYTECODE='1', TMPDIR=str(work))


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


def pin():
    sources = {}
    for name in ['src/net-utils/vendor/tokio-1.53.1', 'src/net-utils/vendor/pin-project-lite-0.2.19',
                 'src/node115-base/vendor/anyhow-1.0.86']:
        paths = sorted((Path(name)/'src').rglob('*.rs'))
        fingerprint = ''.join(f'{digest(path)}  {path}\n' for path in paths)
        sources[name] = dict(files=len(paths), sha256=sha256(fingerprint.encode()).hexdigest())
    for path in ['src/node115-db/archive-block/async_reader.rs',
                 'research/work-items/RE-011-i3922-store-block-at/harness/evm_rpc/src/evm_store.rs',
                 'research/work-items/RE-011-i3922-store-range/harness/base/src/lu.rs',
                 'research/work-items/RE-011-i3922-store-range/harness/db/src/block_reader.rs',
                 'research/work-items/RE-011-node115-i3922-pair-a/response.rs']:
        sources[path] = digest(Path(path))
    return sources


def require(test, reason):
    if not test:
        raise ValueError(reason)


def run(*cmd):
    subprocess.run(cmd, check=True)


def main():
    print(packet.name, '#3922 Linux x86-64 #115')
    print('python3 -B research/work-items/RE-011-node115-i3922-step2-a/replay.py')
    print('SHA-256', digest(root/'artifacts/node/115/hl-node'))
    print(platform.system(), platform.machine(), 'Python', platform.python_version(),
          'Capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    run('rustc', '+1.95.0', '-Vv')
    require(pin() == json.loads((packet/'inputs.json').read_bytes()), 'source pin')
    previous = None
    for j in [1, 2]:
        print('clean serial build', j, flush=True)
        with TemporaryDirectory(dir=work) as tmp:
            d = Path(tmp)
            run('bash', packet/'build.sh', d)
            run('bash', packet/'test.sh', d)
            run(sys.executable, '-B', packet/'verify.py', d, d/'records.json')
            require((d/'records.json').read_bytes() == (packet/'records.json').read_bytes(),
                    'comparison records changed')
            objects = {str(f.relative_to(d)): digest(f) for f in sorted(d.rglob('mybin.mybin.*.rcgu.o'))}
            require(len(objects) == 17, 'missing compiler objects')
            if previous is not None:
                require(objects == previous, 'compiler object drift')
            previous = objects
            if j == 1:
                # Keep all 17 input objects. Reclaim the temporary bitcode before
                # compiling the local-handle control.
                for path in sorted(d.rglob('mybin.*.bc')):
                    path.unlink()
                run('bash', packet/'control.sh', d)
                run(sys.executable, '-B', packet/'verify.py', '--control', d/'control', d/'control.json')
                require((d/'control.json').read_bytes() == (packet/'control.json').read_bytes(),
                        'control records changed')
    print('PASS 17/17 identical consumer CGU objects, both comparisons match records.json')


if __name__ == '__main__':
    main()
