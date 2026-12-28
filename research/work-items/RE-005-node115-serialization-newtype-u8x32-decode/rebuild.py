#!/usr/bin/env python3
"""RE-005: node #115 decoders of a newtype over [u8; 32] that call bincode_fork::decode_u8_array::<32>.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check     compare the committed linked bodies with the target FDE extents
  rebuild.py --rebuild   recompile harness/ with rustc 1.95.0, re-place the call, require identical outputs
  rebuild.py --write     --rebuild, then write bodies.bin and records.json

The only relocation (the call to decode_u8_array::<32>) is placed without reading the measured
displacement: the callee is the nearest target FDE whose body equals the compiled callee body
outside the callee's own relocation fields. The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOWS = [0x2941350, 0x2e4c0d0, 0x4e182e0, 0x5434b30]
FLAGS = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
PLT32 = 4


def check(ok, msg):
    if not ok:
        raise SystemExit('FAIL: ' + msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Obj:
    def __init__(self, data):
        self.data = data
        shoff = struct.unpack_from('<Q', data, 40)[0]
        count, _ = struct.unpack_from('<HH', data, 60)
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i) for i in range(count)]
        symtab = next(s for s in self.sh if s[1] == 2)
        strs = self.sh[symtab[6]][4]
        self.syms = []
        for pos in range(symtab[4], symtab[4] + symtab[5], 24):
            name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', data, pos)
            self.syms.append((self.cstr(strs + name), info & 15, shndx, value, size))
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                rows = []
                for pos in range(s[4], s[4] + s[5], 24):
                    off, info, add = struct.unpack_from('<QQq', data, pos)
                    rows.append(dict(offset=off, kind=info & 0xffffffff, addend=add, symbol=self.syms[info >> 32][0]))
                self.rel[s[7]] = rows

    def cstr(self, pos):
        return self.data[pos:self.data.index(b'\0', pos)].decode()

    def function(self, pattern):
        hits = [s for s in self.syms if s[1] == 2 and s[2] and re.search(pattern, s[0])]
        check(len(hits) == 1, f'{len(hits)} compiled functions match {pattern}')
        name, _, idx, value, size = hits[0]
        sec = self.sh[idx]
        check(value == 0 and size == sec[5], 'whole-section function ' + name)
        return dict(symbol=name, body=self.data[sec[4]:sec[4] + sec[5]], relocations=self.rel.get(idx, []))


def build(dest):
    def run(*args):
        subprocess.run(['rustc', '+1.95.0', *FLAGS, *map(str, args)], cwd=HERE / 'harness', check=True, capture_output=True)
    run('--crate-type=rlib', '--crate-name=bincode_fork', '-Cembed-bitcode=yes',
        '-o', dest / 'libbincode_fork.rlib', 'bincode-fork/src/lib.rs')
    run('--crate-type=rlib', '--emit=obj', '-Crelocation-model=pie',
        '--extern', f'bincode_fork={dest}/libbincode_fork.rlib', '-o', dest / 'newtype.o', 'newtype.rs')
    obj = Obj((dest / 'newtype.o').read_bytes())
    caller = obj.function(r'7newtype2dg$')
    callee = obj.function(r'15decode_u8_arrayKj20_')
    check(len(caller['relocations']) == 1, 'caller has exactly one relocation')
    r = caller['relocations'][0]
    check(r['kind'] == PLT32 and r['addend'] == -4 and r['symbol'] == callee['symbol'],
          'caller relocation is a PLT32 call of decode_u8_array::<32>')
    return caller, callee


def load_target():
    data = (ROOT / TARGET).read_bytes()
    check(sha(data) == SHA256, 'target SHA-256')
    _, rows, _ = fde_extents(data)
    return data, sections(data), rows


def read_va(data, secs, va, n):
    s = next(s for s in secs if s['type'] != 8 and s['address'] <= va and va + n <= s['address'] + s['size'])
    o = s['offset'] + va - s['address']
    return data[o:o + n]


def masked(body, relocations):
    m = bytearray(body)
    for r in relocations:
        lo = r['offset'] - (2 if r['kind'] in (41, 42) else 0)
        m[lo:r['offset'] + 4] = bytes(r['offset'] + 4 - lo)
    return bytes(m)


def place(data, secs, rows, caller, callee):
    want = masked(callee['body'], callee['relocations'])
    n = len(callee['body'])
    copies = [r['start'] for r in rows if r['end'] - r['start'] == n
              and masked(read_va(data, secs, r['start'], n), callee['relocations']) == want]
    check(copies, 'no target copy of the compiled callee body')
    off = caller['relocations'][0]['offset']
    k, body = len(caller['body']), caller['body']
    same = [r['start'] for r in rows if r['end'] - r['start'] == k
            and (lambda t: t[:off] + t[off + 4:] == body[:off] + body[off + 4:])(read_va(data, secs, r['start'], k))]
    print('same-shape FDEs (equal outside the call field):', [hex(v) for v in same])
    check(same == WINDOWS, 'WINDOWS is exactly the set of same-shape FDEs in the target')
    out = []
    for va in WINDOWS:
        dist = sorted((abs(c - va), c) for c in copies)
        check(len(dist) == 1 or dist[0][0] != dist[1][0], 'ambiguous nearest callee')
        linked = bytearray(caller['body'])
        struct.pack_into('<i', linked, off, dist[0][1] - (va + off + 4))
        out.append(dict(start=va, callee=dist[0][1], body=bytes(linked)))
    return copies, out


def records(data, secs, rows, caller, callee, copies, placed):
    ext = {r['start']: r['end'] for r in rows}
    reg = load_registry(ROOT)['windows']

    def registered(va):
        return [w['id'] for w in reg if w.get('target') == 'node115' and w['start'] <= va < w['end']]
    recs, blob = [], bytearray()
    for p in placed:
        va, body = p['start'], p['body']
        check(ext.get(va) == va + len(body), f'FDE extent of {va:#x} equals compiled length')
        tgt = read_va(data, secs, va, len(body))
        c = compare(body, tgt, [])
        check(c['raw_equal'], f'{va:#x} raw-equal after placement')
        print(f'{va:#x}: callee {p["callee"]:#x} registered as {registered(p["callee"])}; window registered as {registered(va)}')
        recs.append(dict(start=va, end=va + len(body), target_body_sha256=sha(tgt),
                         source_offset=len(blob), source_length=len(body), body_sha256=sha(body),
                         call_offset=caller['relocations'][0]['offset'], callee=hex(p['callee']),
                         raw_equal_bytes=c['raw_equal_bytes'], bytes=c['bytes']))
        blob += body
    unlinked = [compare(caller['body'], read_va(data, secs, p['start'], len(p['body'])), [])['raw_difference_offsets']
                for p in placed]
    return dict(
        target=dict(path=TARGET, sha256=SHA256), rustc='1.95.0 (59807616e 2026-04-14)',
        flags=FLAGS + ['-Crelocation-model=pie', '--crate-type=rlib', '--emit=obj'],
        caller_symbol=caller['symbol'], callee_symbol=callee['symbol'],
        compiled_caller_sha256=sha(caller['body']), compiled_callee_sha256=sha(callee['body']),
        callee_target_copies=[hex(c) for c in copies],
        unlinked_difference_offsets=unlinked, records=recs,
        total=dict(windows=len(recs), bytes=sum(r['bytes'] for r in recs),
                   raw_equal_bytes=sum(r['raw_equal_bytes'] for r in recs))), bytes(blob)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--check', action='store_true')
    g.add_argument('--rebuild', action='store_true')
    g.add_argument('--write', action='store_true')
    a = ap.parse_args()
    data, secs, rows = load_target()
    rec_path, blob_path = HERE / 'records.json', HERE / 'bodies.bin'
    saved = json.loads(rec_path.read_text(encoding="utf-8")) if rec_path.exists() else None
    blob = blob_path.read_bytes() if blob_path.exists() else None
    if a.check:
        check(saved is not None and blob is not None, 'committed outputs present')
        for r in saved['records']:
            body = blob[r['source_offset']:r['source_offset'] + r['source_length']]
            tgt = read_va(data, secs, r['start'], r['end'] - r['start'])
            check(sha(body) == r['body_sha256'] and compare(body, tgt, [])['raw_equal'], f"{r['start']:#x} raw-equal")
            print(f"OK {r['start']:#x}..{r['end']:#x} {r['bytes']} B raw-equal, call -> {r['callee']}")
        t = saved['total']
        print(f"CHECK OK: {t['windows']} windows, {t['raw_equal_bytes']}/{t['bytes']} B raw-equal")
        return
    with tempfile.TemporaryDirectory() as tmp:
        caller, callee = build(Path(tmp))
    copies, placed = place(data, secs, rows, caller, callee)
    rep, new_blob = records(data, secs, rows, caller, callee, copies, placed)
    for r in rep['records']:
        print(f"REBUILT {r['start']:#x}..{r['end']:#x} {r['raw_equal_bytes']}/{r['bytes']} B raw-equal, "
              f"call +{r['call_offset']} -> {r['callee']}")
    print('callee copies in target:', rep['callee_target_copies'])
    print('unlinked raw difference offsets:', rep['unlinked_difference_offsets'])
    if a.write:
        rec_path.write_text(json.dumps(rep, indent=1) + '\n', encoding="utf-8")
        blob_path.write_bytes(new_blob)
        print('WROTE records.json bodies.bin')
    else:
        check(saved == rep and blob == new_blob, 'rebuild differs from committed outputs')
    t = rep['total']
    print(f"REBUILD OK: {t['windows']} windows, {t['raw_equal_bytes']}/{t['bytes']} B raw-equal")


if __name__ == '__main__':
    main()
