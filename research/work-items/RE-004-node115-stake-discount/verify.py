"""Partial replay of the #115 staking tier discount selector at 0x3c154d0.

Builds stake_discount.rs with the toolchain and flags below, extracts the
function body from the object and compares it with the #115 FDE extent.
The result is recorded in comparison.json. It is NOT a match: the candidate has
the same 818-byte length but register allocation differs in three spans.
Run with --write to refresh comparison.json.
"""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import require
from elf_index import sections
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3c154d0, 0x3c15802
NEEDLE = b"12StakeTracker8discount17h"
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=on',
         '--crate-type=lib', '--crate-name=fees_probe', '--emit=obj', '-Ccodegen-units=16',
         '-Cllvm-args=-import-instr-limit=40']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as out:
        subprocess.run([*FLAGS, '--out-dir', out, 'probe.rs'], check=True, cwd=HERE,
                       capture_output=True)
        objs = [f.read_bytes() for f in Path(out).glob('*.o')]
    obj, = [o for o in objs if NEEDLE in o]
    secs = sections(obj)
    data = dict((s['name'], obj[s['offset']:s['offset'] + s['size']]) for s in secs)
    names = data['.strtab']
    syms = []
    for n, info, _, idx, value, length in struct.iter_unpack('<IBBHQQ', data['.symtab']):
        name = names[n:names.index(0, n)].decode()
        if info & 15 == 3:
            name = secs[idx]['name']
        syms.append((name, info & 15, idx, value, length))
    (name, _, idx, pos, size), = [s for s in syms if s[1] == 2 and NEEDLE.decode() in s[0]]
    section = '.text.' + name
    body = data[section]
    require(secs[idx]['name'] == section and pos == 0 and size == len(body), 'function extent')
    rels = []
    for off, info, addend in struct.iter_unpack('<QQq', data['.rela' + section]):
        require(body[off:off + 4] == bytes(4), 'RELA encoding')
        rels.append(dict(offset=off, width=4, kind=info & 0xffffffff,
                         symbol=syms[info >> 32][0], addend=addend))
    return body, rels, name


def spans(a, b, masked):
    out, cur = [], None
    for i in range(len(a)):
        bad = a[i] != b[i] and i not in masked
        if bad and cur is None:
            cur = i
        if not bad and cur is not None:
            out.append([cur, i])
            cur = None
    if cur is not None:
        out.append([cur, len(a)])
    return out


def main():
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    require('release: 1.95.0' in version and 'LLVM version: 22.1.2' in version, 'compiler')
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == SHA, 'expected 115')
    secs = sections(image)
    text, = [s for s in secs if s['name'] == '.text']
    _, frames, _ = fde_extents(image)
    frame, = [f for f in frames if f['start'] == START]
    require(frame['end'] == END, 'FDE extent')
    off = text['offset'] + START - text['address']
    target = image[off:off + END - START]
    source, rels, symbol = build()
    again = build()
    require(again[0] == source, 'build drift')
    masked = set()
    for r in rels:
        masked.update(range(r['offset'], r['offset'] + 4))
    raw_equal = sum(1 for x, y in zip(source, target) if x == y)
    diff = spans(source, target, masked)
    qualified = len(source) == len(target) and not diff
    record = dict(target_sha256=SHA, start=hex(START), end=hex(END),
                  target_body_sha256=sha(target), source_body_sha256=sha(source),
                  source_sha256=sha((HERE / 'stake_discount.rs').read_bytes()),
                  symbol=symbol, length=len(source), target_length=len(target),
                  raw_equal=raw_equal, relocation_fields=len(rels),
                  relocations=[[r["offset"], r["kind"], r["symbol"]] for r in rels],
                  nonrelocation_diff_spans=diff, relocation_qualified=qualified)
    print('RE-004 115 stake discount 0x3c154d0: target %d B, Rust %d B, raw equal %d/%d, %d RELA fields'
          % (len(target), len(source), raw_equal, len(target), len(rels)))
    print('non-relocation differing spans (body offsets):', diff)
    print('relocation-qualified:', qualified)
    text_out = json.dumps(record, indent=2) + '\n'
    path = HERE / 'comparison.json'
    if sys.argv[1:] == ['--write']:
        path.write_text(text_out)
    require(path.read_text() == text_out, 'comparison.json drift')
    print('PARTIAL: same length, not identical.')


if __name__ == '__main__':
    main()
