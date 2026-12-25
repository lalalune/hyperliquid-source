"""Optional fresh issuer controls. Run after the joint build. No executable is run."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
sys.path.insert(0, 'research/work-items/RE-009-i3910-load-reference')
import check as c  # noqa: E402

work = Path(sys.argv[1]).resolve()
flags = ['-Cllvm-args=-import-instr-limit=190', '-Cllvm-args=-import-instr-evolution-factor=0.45',
         '-Cllvm-args=-funcspec-min-codesize-savings=0', '-Cllvm-args=-funcspec-min-latency-savings=0',
         '-Cllvm-args=-funcspec-min-function-size=250']
env = dict(os.environ, CARGO_TARGET_DIR=str(work/'target'), CARGO_BUILD_JOBS='1',
           RAYON_NUM_THREADS='1', CARGO_NET_OFFLINE='true')
for key in ('CARGO_ENCODED_RUSTFLAGS', 'RUSTFLAGS', 'JEMALLOC_OVERRIDE'):
    env.pop(key, None)
node = c.refs.Target()
c.require(c.sha(node.elf.data) == c.TARGET, 'node')


def marker_calls(image, pc, n, markers):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = []
    code = image.read(pc, n)
    for at, size, opcode, _ in md.disasm_lite(code, pc):
        if opcode != 'call' or size not in (5, 6):
            continue
        delta = at-pc
        prefix = code[delta:delta+size-4]
        if prefix not in (b'\xe8', b'\xff\x15'):
            continue
        dest, _ = image.destination(pc, delta+size-4, 9 if size == 6 else 4, 0)
        if dest in markers:
            calls.append((hex(at-pc), prefix.hex(), hex(dest)))
    return calls


def report(path):
    image = c.Link(path)
    markers = {a for a, n in image.elf.names.items()
               if c.refs.plain(n) in ('_ZN15checkpoint_scan6marker', '_ZN15checkpoint_scan9by_height6marker')}
    print('image', c.sha(image.elf.data), 'marker copies', len(markers))
    for addr, name in sorted(image.elf.names.items()):
        key = c.refs.plain(name)
        if not (key.startswith('_ZN15checkpoint_scan') and
                key.endswith(('5exact', '4scan', '8from_env')) and addr in image.elf.fdes):
            continue
        n = image.elf.fdes[addr]['end']-addr
        if n > 2000:
            print(' ', key, n, 'marker edges', marker_calls(image, addr, n, markers))
    import json
    saved = json.loads(Path(__file__).with_name('records.json').read_bytes())
    for row in saved:
        symbol, n = row['symbol'], row['bytes']
        entries = [a for a, v in image.elf.names.items() if c.refs.plain(v) == symbol and
                   a in image.elf.fdes and image.elf.fdes[a]['end']-a == n]
        if not entries:
            print(' ', row['start'], 'different extent')
            continue
        a, = entries
        actual = c.mask(image.read(a, n), [f['offset'] for f in row['fields']])
        changed = sum(x != y for x, y in zip(actual, bytes.fromhex(row['object']), strict=True))
        if changed:
            print(' ', row['start'], changed, 'differences outside the selected object fields')
            continue
        losses = []
        for f in row['fields']:
            if f['class'] != 'code':
                continue
            k, ref = f['offset'], f['compiled']
            dest, _ = image.destination(a, k, f['kind'], f['delta'])
            size = image.elf.fdes[dest]['end']-dest
            if size != ref['size'] or c.sha(c.mask(image.read(dest, size), ref['fields'])) != ref['sha256']:
                losses.append((hex(k), ref['size'], size))
        print(' ', row['start'], 'direct helper body differences', losses)


for role in ('public-marker', 'normal-import-depth', 'safe-icf'):
    stage = work/role
    shutil.copytree(work/'stage', stage, symlinks=True)
    root = stage/'work/scan'
    options = list(flags)
    if role == 'public-marker':
        lib = root/'paths.rs'
        db = root/'db/src/db_home.rs'
        lib.write_text(lib.read_text()+'\npub use by_height::marker;\n')
        db.write_text(db.read_text().replace('#[inline(never)]\npub fn marker',
            '#[cfg(driver)]\nuse checkpoint_scan::marker;\n#[cfg(not(driver))]\n#[inline(never)]\npub fn marker'))
    elif role == 'normal-import-depth':
        options.remove(flags[1])
    else:
        options.append('-Clink-arg=-Wl,--icf=safe')
    print(role, flush=True)
    command = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release',
               '--manifest-path', str(root/'Cargo.toml'), '--config',
               'profile.release.package.checkpoint-scan.codegen-units=12', '--bin', 'checkpoint-scan',
               '--', '--cfg', 'driver', '--check-cfg', 'cfg(driver)', '-Ccodegen-units=8', *options]
    with (stage/'cargo.log').open('w') as log:
        subprocess.run(command, env=env, stdout=log, stderr=log, check=True)
    report(work/'target/release/checkpoint-scan')
