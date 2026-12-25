"""Static comparison of the node #115 timed spot order placement copies 0x55f8b70 (ExL), 0x55f9290 and 0x2c6b3b0 (ExM).

timed.rs is compiled twice as a bin (rustc 1.95.0, -Clto=thin -Csave-temps, -Cllvm-args=-import-instr-limit=30,
no real link: -Clinker=true), once with --cfg exl. The post-LTO object holding the `vv_` timing wrapper is read.
Nothing built is run. Without --write the script checks that bodies.bin and records.json are reproduced exactly.
"""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools')]
import byte_progress
import elf_index

TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings',
         '-Clto=thin', '-Csave-temps', '--crate-name=p', '-Cdefault-linker-libraries=no',
         '-Cllvm-args=-import-instr-limit=30', '-Clinker=true']
BUILDS = {'exm': [], 'exl': ['--cfg', 'exl']}
TARGETS = [(0x55F8B70, 'exl'), (0x55F9290, 'exm'), (0x2C6B3B0, 'exm')]
SIZE = 1813
PCREL = {2, 4, 9, 41, 42}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def run(args, cwd):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=cwd)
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


def build(out, cfg):
    d = out / cfg
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    if run(['rustc', '+1.95.0', '--version'], d).strip() != TOOLCHAIN:
        sys.exit('toolchain')
    shutil.copy(HERE / 'timed.rs', d / 'p.rs')
    run(FLAGS + BUILDS[cfg] + ['p.rs', '-o', 'p'], d)
    hits = [f for o in sorted(d.glob('*.rcgu.o')) for f in functions(o.read_bytes()) if 'vv_' in f[0]]
    if len(hits) != 1:
        sys.exit('expected one vv_ body for %s, found %d' % (cfg, len(hits)))
    name, body, rel = hits[0]
    if any(r['kind'] not in PCREL for r in rel):
        sys.exit('non PC-relative relocation')
    return name, body, rel


def audit(out, write):
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if sha(node) != TARGET_SHA:
        sys.exit('target digest')
    text = [s for s in elf_index.sections(node) if s['name'] == '.text'][0]
    built = {cfg: build(out, cfg) for cfg in BUILDS}
    blob, offsets = bytearray(), {}
    for cfg in ('exl', 'exm'):
        offsets[cfg] = len(blob)
        blob += built[cfg][1]
    records = []
    for start, cfg in TARGETS:
        off = text['offset'] + start - text['address']
        native = node[off:off + SIZE]
        name, body, rel = built[cfg]
        cmp = byte_progress.compare(body, native, rel)
        diff = cmp['non_relocation_difference_offsets']
        print(hex(start), cfg, 'target', len(native), 'built', len(body), 'relocations', len(rel),
              'raw_equal', cmp['raw_equal'], 'non-relocation differences', len(diff),
              ('%#x-%#x' % (diff[0], diff[-1])) if diff else '')
        records.append(dict(start=start, end=start + SIZE, target_body_sha256=sha(native), symbol=name, build=cfg,
                            source_offset=offsets[cfg], source_length=len(body), source_body_sha256=sha(body),
                            relocations=rel, non_relocation_difference_offsets=diff))
    result = dict(target_sha256=TARGET_SHA, toolchain=TOOLCHAIN, flags=FLAGS[3:], records=records)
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
