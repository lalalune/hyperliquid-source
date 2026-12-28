"""RE-001 #3914. Build the map and quantity dependencies for both codecs."""
import os
from pathlib import Path
import runpy
import subprocess
import sys

here = Path(__file__).resolve().parent
d = Path(sys.argv[1]).resolve()
m = runpy.run_path(str(here/'tracker_build.py'))
p = m['stage'](d, 'agent')
manifest = p/'Cargo.toml'
manifest.write_text(manifest.read_text().replace('node-runtime/vendor/memchr-2.8.3',
                                                  'global-constants/vendor/memchr-2.8.2'))
lock = p/'Cargo.lock'
lock.write_text(lock.read_text().replace('name = "memchr"\nversion = "2.8.3"',
                                         'name = "memchr"\nversion = "2.8.2"'))
flags = ['-Csymbol-mangling-version=v0', '--cap-lints', 'allow', '--remap-path-prefix='+str(Path.home())+'=~']
for path in (m['VENDOR']/'serde_core-1.0.229', m['VENDOR']/'rmp-serde-1.3.0', m['JSON']):
    flags.append(f"--remap-path-prefix={path}={m['BASE']['TARGET_VENDOR']}/{path.name.rsplit('-', 1)[0]}")
env = dict(os.environ, CARGO_TARGET_DIR=str(d/'agent-target'), CARGO_INCREMENTAL='0',
           CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
subprocess.run(['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release',
                '--target', 'x86_64-unknown-linux-gnu', '--manifest-path', str(manifest),
                '-p', 'alt_state_decode', '-j3'], env=env, check=True)
