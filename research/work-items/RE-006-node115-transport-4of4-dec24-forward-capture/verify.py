#!/usr/bin/env python3
"""The blocking forwarder's capture 0x5a5ba50 of node #115 without compiler flags: verify.py [--self-test] [--rebuild] [--write]

closure.py of RE-006-node115-transport-unwind-closure-dec24 compares extent, code outside relocation fields, unwind record,
exception table and direct branches. --rebuild also builds the program with a counter type that an upstream crate shares
and requires the size and code that shared.json records. Nothing is linked or run.
"""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

require, uc, ROOT = closure.require, closure.uc, closure.ROOT
VENDOR, START = ROOT / 'src/net-utils/vendor', 0x5a5ba50
MESSAGES = HERE.parent / 'RE-008-node115-consensus-identity-batch-17/source/messages.rs'
HEAP = HERE.parent / 'RE-006-node115-transport-4of4-dec24-channel-constructors/harness/heap.rs'
SHARED = []


def build(out, env, shared):
    out.mkdir(exist_ok=True)

    def rustc(name, source, *words, edition='2021'):
        closure.run(['rustc', '+1.95.0', f'--edition={edition}', '-Copt-level=3', '-Coverflow-checks=yes', '--cap-lints=allow',
                     '--target', closure.TRIPLE, '-L', str(out), '--out-dir', str(out), '--crate-name', name, *words, str(source)], env, out)
    rlib = ('--crate-type=rlib', '-Clinker-plugin-lto')
    crate = lambda *names: [w for n in names for w in ('--extern', f'{n}={out}/lib{n}.rlib')]  # noqa: E731
    rustc('pin_project_lite', VENDOR / 'pin-project-lite-0.2.19/src/lib.rs', *rlib, edition='2018')
    rustc('tokio', VENDOR / 'tokio-1.53.1/src/lib.rs', *rlib, '--cfg', 'feature="sync"', *crate('pin_project_lite'))
    rustc('heap', HEAP, *rlib, edition='2024')
    rustc('messages', MESSAGES, *rlib, '-Ccodegen-units=2', *crate('tokio'))
    rustc('capture', HERE / 'harness/capture.rs', *rlib, *(('--cfg', 'shared') if shared else ()), '-Ccodegen-units=8',
          *crate('messages', 'tokio'))
    rustc('app', HERE / 'harness/app.rs', '-Clto=thin', '-Csave-temps', '-Clinker=true', *crate('capture', 'heap'))
    return out


def capture_of(folder):
    """Size and code digest of the capture's drop function in a build."""
    found = set()
    for path in sorted(p for p in folder.glob('app*.o') if 'no-opt' not in p.name):
        obj = uc.Object(path.read_bytes())
        for names, sec, offset, size in obj.functions():
            if any('drop_in_place$LT$capture..Forward$GT$' in n for n in names):
                found.add((size, closure.hashlib.sha256(bytes(obj.body(sec, offset, size)[0])).hexdigest()))
    require(len(found) == 1, f'{len(found)} drop functions of the capture')
    return dict(zip(('bytes', 'sha256'), found.pop()))


def program(out, env):
    SHARED.append(capture_of(build(out / 'shared', env, True)))
    return [build(out / 'own', env, False)]


def main():
    code = closure.main(HERE, 'transport', {START: 'program'}, {'program': program})
    path = HERE / 'shared.json'
    if SHARED:
        require(all(s == SHARED[0] for s in SHARED), 'the two builds with a shared counter differ')
        if '--write' in sys.argv:
            path.write_text(json.dumps(SHARED[0], indent=1, sort_keys=True) + '\n')
        require(json.loads(path.read_text()) == SHARED[0], 'the build with a shared counter gives another function')
        print('rebuilt control equals shared.json')
    row = json.loads(path.read_text())
    target = uc.load_target()
    size = target.fdes[START]['end'] - START
    require(row['bytes'] == 128 and size == 123, 'control: size')
    print(f"counter type shared with an upstream crate: {row['bytes']} bytes, #115 has {size}")
    return code


if __name__ == '__main__':
    sys.exit(main())
