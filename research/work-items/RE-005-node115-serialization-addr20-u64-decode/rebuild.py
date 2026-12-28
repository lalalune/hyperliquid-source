#!/usr/bin/env python3
"""RE-005: node #115 0x29356c0 = Decode of a repr(C) struct { 20-byte address (two newtype layers), u64 }.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare the committed linked body with the target FDE extent
  rebuild.py --rebuild     recompile harness/pair.rs with rustc 1.95.0, re-place both calls, require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   compile the harness/neg_*.rs variants and print their lengths and raw-equal counts

Both relocations (PLT32 calls) are placed without reading the measured displacement: each call goes to
the nearest #115 FDE that is a copy of its callee. decode_u8_array::<20>: FDEs whose body equals the
compiled callee outside its relocation fields. u64::decode: registered serialization windows labelled
'<u64 as Decode>::decode' (the compiled u64::decode body is not byte-equal to them, see README).
The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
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
sys.path.insert(0, str(ROOT / 'research/work-items/RE-005-node115-serialization-newtype-u8x32-decode'))
from byte_progress import compare, load_registry  # noqa: E402
from rebuild import Obj, check, load_target, masked, read_va, sha  # noqa: E402

WINDOW = 0x29356c0
FLAGS = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
PLT32 = 4
U64_LABEL = '<u64 as Decode>::decode'
NEGATIVES = ['neg_one_wrapper', 'neg_no_repr_c', 'neg_let_bindings']


def build(dest, name='pair'):
    def run(*args):
        subprocess.run(['rustc', '+1.95.0', *FLAGS, *map(str, args)], cwd=HERE / 'harness', check=True, capture_output=True)
    rlib = dest / 'libbincode_fork.rlib'
    if not rlib.exists():
        run('--crate-type=rlib', '--crate-name=bincode_fork', '-Cembed-bitcode=yes', '-o', rlib, 'bincode-fork/src/lib.rs')
    run('--crate-type=rlib', '--emit=obj', '-Crelocation-model=pie',
        '--extern', f'bincode_fork={rlib}', '-o', dest / f'{name}.o', f'{name}.rs')
    obj = Obj((dest / f'{name}.o').read_bytes())
    caller = obj.function(r'1SNtNtCs[0-9A-Za-z_]+_12bincode_fork2de6Decode6decode')
    return obj, caller


def place(data, secs, rows, obj, caller):
    reg = load_registry(ROOT)['windows']
    starts = {r['start'] for r in rows}
    calls = []
    for r in caller['relocations']:
        check(r['kind'] == PLT32 and r['addend'] == -4, f'relocation at +{r["offset"]} is a PLT32 call')
        callee = obj.function(re.escape(r['symbol']) + '$')
        if 'decode_u8_array' in r['symbol']:
            n = len(callee['body'])
            want = masked(callee['body'], callee['relocations'])
            copies = [q['start'] for q in rows if q['end'] - q['start'] == n
                      and masked(read_va(data, secs, q['start'], n), callee['relocations']) == want]
            rule = 'FDE body equal to compiled decode_u8_array::<20> outside its relocation fields'
        else:
            check('2deyNt' in r['symbol'], 'second callee is <u64 as Decode>::decode (v0 basic type y)')
            copies = sorted(w['start'] for w in reg if w.get('target') == 'node115'
                            and U64_LABEL in w.get('label', '') and w['start'] in starts)
            rule = 'registered serialization window labelled ' + U64_LABEL
        check(copies, 'no target copy for ' + r['symbol'])
        dist = sorted((abs(c - WINDOW), c) for c in copies)
        check(len(dist) == 1 or dist[0][0] != dist[1][0], 'ambiguous nearest callee')
        calls.append(dict(offset=r['offset'], symbol=r['symbol'], rule=rule,
                          copies=[hex(c) for c in copies], callee=dist[0][1]))
    linked = bytearray(caller['body'])
    for c in calls:
        struct.pack_into('<i', linked, c['offset'], c['callee'] - (WINDOW + c['offset'] + 4))
    return calls, bytes(linked)


def same_shape(data, secs, rows, caller):
    k, body = len(caller['body']), caller['body']
    holes = set()
    for r in caller['relocations']:
        holes |= set(range(r['offset'], r['offset'] + 4))
    keep = lambda b: bytes(x for i, x in enumerate(b) if i not in holes)
    return [r['start'] for r in rows if r['end'] - r['start'] == k
            and keep(read_va(data, secs, r['start'], k)) == keep(body)]


def report(data, secs, rows, caller, calls, linked):
    ext = {r['start']: r['end'] for r in rows}
    reg = load_registry(ROOT)['windows']
    check(ext.get(WINDOW) == WINDOW + len(linked), 'FDE extent of the window equals compiled length')
    tgt = read_va(data, secs, WINDOW, len(linked))
    c = compare(linked, tgt, [])
    check(c['raw_equal'], 'window raw-equal after placement')
    unlinked = compare(caller['body'], tgt, [])['raw_difference_offsets']
    callees = {hex(x['callee']): [w['id'] for w in reg if w.get('target') == 'node115' and w['start'] == x['callee']]
               for x in calls}
    rec = dict(start=WINDOW, end=WINDOW + len(linked), target_body_sha256=sha(tgt), source_offset=0,
               source_length=len(linked), body_sha256=sha(linked), raw_equal_bytes=c['raw_equal_bytes'], bytes=c['bytes'],
               calls=[dict(offset=x['offset'], callee=hex(x['callee']), rule=x['rule'], target_copies=x['copies'])
                      for x in calls])
    return dict(target=dict(path='artifacts/node/115/hl-node', sha256=load_target.__globals__['SHA256']),
                rustc='1.95.0 (59807616e 2026-04-14)',
                flags=FLAGS + ['-Crelocation-model=pie', '--crate-type=rlib', '--emit=obj'],
                caller_symbol=caller['symbol'], compiled_caller_sha256=sha(caller['body']),
                same_shape_fdes=[hex(v) for v in same_shape(data, secs, rows, caller)],
                unlinked_difference_offsets=unlinked, callee_registry_ids=callees, records=[rec],
                total=dict(windows=1, bytes=c['bytes'], raw_equal_bytes=c['raw_equal_bytes']))


def negatives(data, secs, rows):
    tgt_len = {r['start']: r['end'] - r['start'] for r in rows}[WINDOW]
    tgt = read_va(data, secs, WINDOW, tgt_len)
    with tempfile.TemporaryDirectory() as tmp:
        for name in NEGATIVES:
            obj, caller = build(Path(tmp), name)
            b = caller['body']
            n = min(len(b), tgt_len)
            eq = sum(1 for i in range(n) if b[i] == tgt[i])
            print(f'NEGATIVE {name}: {len(b)} B (target {tgt_len} B), {eq}/{tgt_len} B equal at the same offset, '
                  f'equal outside relocations: {same_shape(data, secs, rows, caller) == [WINDOW]}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ('--check', '--rebuild', '--write', '--negatives'):
        g.add_argument(f, action='store_true')
    a = ap.parse_args()
    data, secs, rows = load_target()
    rec_path, blob_path = HERE / 'records.json', HERE / 'bodies.bin'
    saved = json.loads(rec_path.read_text(encoding="utf-8")) if rec_path.exists() else None
    blob = blob_path.read_bytes() if blob_path.exists() else None
    if a.negatives:
        negatives(data, secs, rows)
        return
    if a.check:
        check(saved is not None and blob is not None, 'committed outputs present')
        for r in saved['records']:
            body = blob[r['source_offset']:r['source_offset'] + r['source_length']]
            tgt = read_va(data, secs, r['start'], r['end'] - r['start'])
            check(sha(body) == r['body_sha256'] and compare(body, tgt, [])['raw_equal'], f"{r['start']:#x} raw-equal")
            print(f"OK {r['start']:#x}..{r['end']:#x} {r['bytes']} B raw-equal, calls -> "
                  + ', '.join(c['callee'] for c in r['calls']))
        t = saved['total']
        print(f"CHECK OK: {t['windows']} windows, {t['raw_equal_bytes']}/{t['bytes']} B raw-equal")
        return
    with tempfile.TemporaryDirectory() as tmp:
        obj, caller = build(Path(tmp))
        calls, linked = place(data, secs, rows, obj, caller)
    rep = report(data, secs, rows, caller, calls, linked)
    print('compiled caller', caller['symbol'], len(caller['body']), 'B')
    print('same-shape FDEs (equal outside the call fields):', rep['same_shape_fdes'])
    print('unlinked raw difference offsets:', rep['unlinked_difference_offsets'])
    for c in rep['records'][0]['calls']:
        print(f"call +{c['offset']} -> {c['callee']} ({c['rule']}; copies {c['target_copies']})")
    print('callee registry ids:', rep['callee_registry_ids'])
    r = rep['records'][0]
    print(f"REBUILT {r['start']:#x}..{r['end']:#x} {r['raw_equal_bytes']}/{r['bytes']} B raw-equal")
    if a.write:
        rec_path.write_text(json.dumps(rep, indent=1) + '\n', encoding="utf-8")
        blob_path.write_bytes(linked)
        print('WROTE records.json bodies.bin')
    else:
        check(saved == rep and blob == linked, 'rebuild differs from committed outputs')
    print(f"REBUILD OK: 1 windows, {r['raw_equal_bytes']}/{r['bytes']} B raw-equal")


if __name__ == '__main__':
    main()
