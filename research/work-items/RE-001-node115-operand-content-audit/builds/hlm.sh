#!/bin/bash
# hlm.sh PACKET: the builds that a packet lists in cases.json (manifest, package, units, flags), with the command of its verify.py
python3 -B - "$1" "$PWD/$O" <<'PY'
import json, os, subprocess, sys, tomllib
from pathlib import Path
here = Path('research/work-items').resolve() / sys.argv[1]; doc = json.loads((here / 'cases.json').read_text())
for name, b in (doc.get('builds') or {'main': doc.get('build', {})}).items():
    m = here / b.get('manifest', 'harness/Cargo.toml'); t = Path(sys.argv[2]) / name; toml = tomllib.loads(m.read_text())
    pkg = b.get('package') or toml['package']['name']; env = dict(os.environ)
    if b.get('all_units'): env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = str(b['all_units'])
    own = ['-Ccodegen-units=%d' % b['units']] if b.get('units') else []
    subprocess.run(['cargo', 'rustc', '--release', '--offline', '--locked', '--target', 'x86_64-unknown-linux-gnu', '--manifest-path', str(m), '--target-dir', str(t), '-p', pkg,
                    *b.get('cargo', []), '--', '-Csymbol-mangling-version=v0', *own, *b.get('flags', [])], env=env, cwd=m.parent)
PY
