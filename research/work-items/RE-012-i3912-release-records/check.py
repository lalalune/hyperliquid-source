"""RE-012 #3912. Compare the release records function with node #115 0x15a20a0.

check.py                        replay records.json and body.bin against the target
check.py --build DIR [--write]  compile harness/ in a new DIR, compare, then replay
check.py --register             write the window

The comparison itself is that of RE-012-i3912-upload-signer-quorum/check.py.
"""
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('release_records_compare', HERE.parent / 'RE-012-i3912-upload-signer-quorum/check.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
START, SIZE = 0x15a20a0, 5982
C.HERE = HERE
C.TARGETS = {START: (SIZE, 'release_records7release', 0x5a35f50, 0x5a36176, 'Release record of a node binary')}


def cargo(folder):
    deps = folder / 'target/release/deps'
    for path in sorted(deps.glob('release_records-*')):
        path.unlink()
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder / 'target'), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet', '--jobs', '4', '--manifest-path',
                    str(HERE / 'harness/Cargo.toml')], env=env, check=True, stderr=subprocess.DEVNULL)
    out = folder / 'objects'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    for path in sorted(deps.glob('release_records-*.rcgu.o')):
        shutil.move(path, out / path.name)
    for path in sorted((folder / 'target').rglob('*.bc')):
        path.unlink()
    return [C.U.Object(p.read_bytes()) for p in sorted(out.iterdir()) if p.read_bytes()[:4] == b'\x7fELF']


def pointed(o, shndx, at):
    """As in the other packet, and a reference to a static text: its bytes and its length."""
    data, rels = o.section(shndx), o.relocations(shndx)
    if at in rels and rels[at][0] == C.U.R_64 and len(data) == at + 16:
        _, symbol, addend = rels[at]
        size, = struct.unpack_from('<Q', data, at + 8)
        off = o.syms[symbol][3] + addend
        return dict(table=[o.section(o.syms[symbol][2])[off:off+size].decode()], length=size)
    return base_pointed(o, shndx, at)


def check(start, doc, body, node, quiet=False):
    base_check(start, doc, body, node, quiet)
    for f in doc['fields']:
        if 'length' in f:
            at = start + f['offset'] + 4
            value, = struct.unpack('<i', node.at(at - 4, 4))
            C.require(struct.unpack('<Q', node.at(at + value + 8, 8)) == (f['length'],), 'text length')


def register(doc, code, node):
    from vaults_registry_i3925 import load, upsert_windows
    js, binary = ((HERE / n).relative_to(C.ROOT).as_posix() for n in ('records.json', 'body.bin'))
    digest = C.U.hashlib.sha256
    window = dict(id='node115-release-records-15a20a0', component='node-runtime', target='node115', start=START, end=START + SIZE,
                  label='Release record of a node, hotfix, visor or publisher binary (0x15a20a0)',
                  target_body_sha256=digest(node.image.body(START, SIZE)).hexdigest(),
                  source=dict(path=binary, encoding='binary', offset=0, length=SIZE, body_sha256=digest(code).hexdigest()),
                  source_kind='first-party clean-room rebuild', boundary_basis='Complete #115 FDE; CFI, LSDA and referents agree',
                  evidence=js, relocations=dict(path=js, pointer=['functions', f'{START:#x}', 'relocations']))
    hits = [w['id'] for w in load()['windows'] if w['target'] == 'node115' and w['start'] < START + SIZE and w['end'] > START]
    C.require(hits in ([], [window['id']]), f'already registered {hits}')
    upsert_windows([window], shard='research/byte-windows/fp-node-runtime.json',
                   evidence={n: digest((C.ROOT / n).read_bytes()).hexdigest() for n in (js, binary)})
    print('registered', window['id'])


base_pointed, base_check = C.pointed, C.check
C.cargo, C.register, C.pointed, C.check = cargo, register, pointed, check

if __name__ == '__main__':
    C.main()
