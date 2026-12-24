"""Static comparison of the node #115 backstop liquidator order 0x2c75420 and its twins 0x560b5f0, 0x560b7f0.

main.rs is built with cargo (rustc 1.95.0, thin LTO, empty CARGO_HOME, --offline --locked; the only dependencies are
the vendored indexmap 2.7.1, hashbrown 0.15.2 and equivalent 1.0.3 under src/). RUSTFLAGS add -Csave-temps,
-Cllvm-args=-import-instr-limit=30 and -Clinker=true, so nothing is linked or run. The post-LTO objects hold one
`backstop_order` body per exchange layout. Without --write the script checks that bodies.bin and records.json are
reproduced byte for byte.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools')]
import byte_progress
import elf_index

TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
RUSTFLAGS = '-Csave-temps -Cllvm-args=-import-instr-limit=30 -Clinker=true'
# (start, aux state displacement of the layout)
TARGETS = [(0x2C75420, 0x3AD8), (0x560B5F0, 0x3AD8), (0x560B7F0, 0x4648)]
SIZE = 501
PCREL = {2, 4, 9, 41, 42}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def run(args, cwd, env=None):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=cwd, env=env)
    if r.returncode:
        sys.exit(r.stderr[-3000:])
    return r.stdout


def functions(obj):
    """Yield (name, body, relocations) for each whole-section STT_FUNC of an ELF64 relocatable object."""
    shoff = struct.unpack_from('<Q', obj, 40)[0]
    entsize, count, _ = struct.unpack_from('<HHH', obj, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * entsize) for i in range(count)]
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2)
    strs = obj[sh[sh[symtab][6]][4]:][:sh[sh[symtab][6]][5]]
    relocs = {}
    for s in sh:
        if s[1] == 4:
            relocs.setdefault(s[7], []).extend(
                struct.unpack_from('<QQq', obj, p) for p in range(s[4], s[4] + s[5], 24))
    for pos in range(sh[symtab][4], sh[symtab][4] + sh[symtab][5], 24):
        name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', obj, pos)
        if info & 15 != 2 or not 0 < shndx < count or value or sh[shndx][5] != size or not size:
            continue
        rows = [dict(offset=o, kind=i & 0xffffffff, addend=a) for o, i, a in relocs.get(shndx, [])]
        yield (strs[name:strs.index(0, name)].decode(), obj[sh[shndx][4]:sh[shndx][4] + size],
               sorted(rows, key=lambda r: r['offset']))


def build(out):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    if run(['rustc', '+1.95.0', '--version'], out).strip() != TOOLCHAIN:
        sys.exit('toolchain')
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, CARGO_HOME=home, CARGO_TARGET_DIR=str(out), RUSTFLAGS=RUSTFLAGS, CARGO_BUILD_JOBS='8')
        env.pop('RUSTC_WRAPPER', None)
        run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
             '--manifest-path', HERE / 'Cargo.toml'], HERE, env)
    hits = {}
    for o in sorted((out / 'release/deps').glob('*.rcgu.o')):
        data = o.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        for name, body, rel in functions(data):
            if '14backstop_order17h' not in name:
                continue
            aux = [d for d in sorted({d for _, d in TARGETS}) if b'\x48\x8d\x93' + struct.pack('<I', d) in body]
            if len(aux) != 1:
                sys.exit('cannot place layout of %s' % name)
            if any(r['kind'] not in PCREL for r in rel):
                sys.exit('non PC-relative relocation')
            if hits.setdefault(aux[0], (name, body, rel))[1] != body:
                sys.exit('two different bodies for layout %#x' % aux[0])
    if sorted(hits) != sorted({d for _, d in TARGETS}):
        sys.exit('expected one body per layout, found %s' % sorted(hits))
    return hits


def audit(out, write):
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if sha(node) != TARGET_SHA:
        sys.exit('target digest')
    text = [s for s in elf_index.sections(node) if s['name'] == '.text'][0]
    built = build(out)
    blob, offsets = bytearray(), {}
    for aux in sorted(built):
        offsets[aux] = len(blob)
        blob += built[aux][1]
    records = []
    for start, aux in TARGETS:
        off = text['offset'] + start - text['address']
        native = node[off:off + SIZE]
        name, body, rel = built[aux]
        cmp = byte_progress.compare(body, native, rel)
        diff = cmp['non_relocation_difference_offsets']
        print(hex(start), 'aux %#x' % aux, 'target', len(native), 'built', len(body), 'relocations', len(rel),
              'raw_equal', cmp['raw_equal'], 'non-relocation differences', len(diff),
              ('%#x-%#x' % (diff[0], diff[-1])) if diff else '')
        records.append(dict(start=start, end=start + SIZE, target_body_sha256=sha(native), symbol=name, aux=aux,
                            source_offset=offsets[aux], source_length=len(body), source_body_sha256=sha(body),
                            relocations=rel, non_relocation_difference_offsets=diff))
    result = dict(target_sha256=TARGET_SHA, toolchain=TOOLCHAIN, rustflags=RUSTFLAGS,
                  cargo_lock_sha256=sha((HERE / 'Cargo.lock').read_bytes()), records=records)
    for fname, data in (('bodies.bin', bytes(blob)), ('records.json', (json.dumps(result, indent=1) + '\n').encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        if path.read_bytes() != data:
            sys.exit('%s not reproduced' % fname)
        print(fname, sha(data))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--write', action='store_true')
    a = p.parse_args()
    audit(a.out.resolve(), a.write)
