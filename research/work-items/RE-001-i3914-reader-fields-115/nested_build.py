"""RE-001 #3914. Rebuild the JSON key routes and the three time reader controls."""
import os
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE/'tracker_build.py'))
BASE, VENDOR, JSON = B['BASE'], B['VENDOR'], B['JSON']


def build(folder):
    dest = folder/'keyd'
    stage = HERE.parent/'RE-001-foundation-key-json/stage.py'
    subprocess.run([sys.executable, '-B', str(stage), str(dest)], check=True)
    for path in sorted(dest.rglob('Cargo.toml')):
        text = path.read_text().replace(str(VENDOR/'serde_json-1.0.154'), str(JSON))
        path.write_text(text.replace('"=1.0.154"', '"=1.0.152"'))
    lock = dest/'Cargo.lock'
    lock.write_text(lock.read_text().replace('name = "serde_json"\nversion = "1.0.154"',
                                             'name = "serde_json"\nversion = "1.0.152"'))
    keep = folder/'keyd.objects'
    keep.mkdir()
    flags = ['-Clinker='+str(BASE['NAMES']/'keep.sh'), '--cap-lints', 'allow',
             '-Csymbol-mangling-version=v0', '--remap-path-prefix='+str(Path.home())+'=~']
    vendor = {'serde_core': VENDOR/'serde_core-1.0.229', 'rmp-serde': VENDOR/'rmp-serde-1.3.0',
              'serde_json': JSON}
    flags.extend(f"--remap-path-prefix={path}={BASE['TARGET_VENDOR']}/{lib}" for lib, path in vendor.items())
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder/'keyd-target'), CARGO_INCREMENTAL='0',
               KEEP=str(keep), CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    triple = B['H']['TRIPLE']
    subprocess.run(['cargo', '+1.95.0', '--config', f'target.{triple}.jemalloc.rustc-cfg=["prefixed"]',
                    'build', '-j3', '--release', '--offline', '--locked', '--target', triple],
                   env=env, cwd=dest, check=True)
    subprocess.run(['bash', str(HERE/'values_build.sh'), str(folder), 'time'], cwd=BASE['ROOT'], check=True)


if __name__ == '__main__':
    build(Path(sys.argv[1]).resolve())
