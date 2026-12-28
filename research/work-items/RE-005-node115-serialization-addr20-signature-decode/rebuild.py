#!/usr/bin/env python3
"""RE-005: node #115 decoders of {20-byte address, signature} and {20-byte address, u64, signature}.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare the committed linked bodies with the target FDE extents
  rebuild.py --rebuild     recompile harness/records.rs with rustc 1.95.0, re-place calls, require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   compare the neg_* functions of the same object and a corrupted body

Windows are the target FDEs equal to a compiled body outside its call fields. Every relocation is a PLT32
call, placed at the nearest target copy of its callee without reading the measured displacement.
The captured binary is parsed, never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
FORK = ITEMS / 'RE-005-node115-serialization-addr20-u64-decode/harness/bincode-fork/src/lib.rs'
spec = importlib.util.spec_from_file_location(
    'u8x32_rebuild', ITEMS / 'RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
base = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(base)
Obj, check, masked, read_va, sha = base.Obj, base.check, base.masked, base.read_va, base.sha

WINDOWS = {'addr_sig': [0x2455370, 0x24e80f0, 0x29357b0], 'addr_u64_sig': [0x2935960]}
NEGATIVES = {'addr_sig': ['neg_addr_whole_sig', 'neg_addr_limb_sig'],
             'addr_u64_sig': ['neg_addr_u64_whole_sig', 'neg_addr_u64_field_sig']}
LABELS = {'9Signature': '<Signature as Decode>::decode', '2deyNt': '<u64 as Decode>::decode'}


def build():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def run(*args):
            subprocess.run(['rustc', '+1.95.0', *base.FLAGS, *map(str, args)], check=True, capture_output=True, cwd=tmp)
        run('--crate-type=rlib', '--crate-name=bincode_fork', '-Cembed-bitcode=yes',
            '-o', tmp / 'libbincode_fork.rlib', FORK)
        run('--crate-type=rlib', '--emit=obj', '-Crelocation-model=pie',
            '--extern', f'bincode_fork={tmp}/libbincode_fork.rlib', '-o', tmp / 'records.o', HERE / 'harness/records.rs')
        return Obj((tmp / 'records.o').read_bytes())


def copies_of(data, secs, rows, registry, obj, symbol):
    if 'decode_u8_array' in symbol:
        callee = obj.function(re.escape(symbol) + '$')
        n = len(callee['body'])
        want = masked(callee['body'], callee['relocations'])
        return ('FDE body equal to compiled decode_u8_array::<20> outside its relocation fields',
                [q['start'] for q in rows if q['end'] - q['start'] == n
                 and masked(read_va(data, secs, q['start'], n), callee['relocations']) == want])
    label = [v for k, v in LABELS.items() if k in symbol]
    check(len(label) == 1, 'unknown callee ' + symbol)
    starts = {q['start'] for q in rows}
    return ('registered window labelled ' + label[0],
            sorted(w['start'] for w in registry if w.get('target') == 'node115'
                   and label[0] in w.get('label', '') and w['start'] in starts))


def same_shape(data, secs, rows, fn):
    n, want = len(fn['body']), masked(fn['body'], fn['relocations'])
    return [q['start'] for q in rows if q['end'] - q['start'] == n
            and masked(read_va(data, secs, q['start'], n), fn['relocations']) == want]


def report(data, secs, rows, obj):
    registry = base.load_registry(ROOT)['windows']
    records, blob = [], b''
    for name, windows in WINDOWS.items():
        fn = obj.function('^' + name + '$')
        same = same_shape(data, secs, rows, fn)
        print(f'{name}: {len(fn["body"])} B, same-shape FDEs:', [hex(v) for v in same])
        check(same == windows, 'windows are exactly the same-shape FDEs')
        for va in windows:
            linked, calls = bytearray(fn['body']), []
            for r in fn['relocations']:
                check(r['kind'] == base.PLT32 and r['addend'] == -4, 'PLT32 call')
                rule, copies = copies_of(data, secs, rows, registry, obj, r['symbol'])
                check(copies, 'no target copy of ' + r['symbol'])
                dist = sorted((abs(c - va), c) for c in copies)
                check(len(dist) == 1 or dist[0][0] != dist[1][0], 'ambiguous nearest callee')
                struct.pack_into('<i', linked, r['offset'], dist[0][1] - (va + r['offset'] + 4))
                calls.append(dict(offset=r['offset'], callee=hex(dist[0][1]), rule=rule,
                                  target_copies=[hex(c) for c in copies]))
            linked = bytes(linked)
            target = read_va(data, secs, va, len(linked))
            check(base.compare(linked, target, [])['raw_equal'], f'{va:#x} raw-equal after placement')
            records.append(dict(function=name, start=va, end=va + len(linked), bytes=len(linked),
                                raw_equal_bytes=len(linked), target_body_sha256=sha(target),
                                compiled_body_sha256=sha(fn['body']), source_offset=len(blob),
                                source_length=len(linked), body_sha256=sha(linked), calls=calls))
            blob += linked
    total = dict(windows=len(records), bytes=len(blob), raw_equal_bytes=len(blob))
    return dict(target=dict(path=base.TARGET, sha256=base.SHA256), rustc='1.95.0 (59807616e 2026-04-14)',
                flags=base.FLAGS + ['-Crelocation-model=pie', '--crate-type=rlib', '--emit=obj'],
                records=records, total=total), blob


def negatives(data, secs, rows, obj):
    for name, variants in NEGATIVES.items():
        va = WINDOWS[name][-1]
        size = {q['start']: q['end'] - q['start'] for q in rows}[va]
        for v in variants:
            fn = obj.function('^' + v + '$')
            n = min(size, len(fn['body']))
            a, b = masked(fn['body'], fn['relocations'])[:n], masked(read_va(data, secs, va, size), fn['relocations'])[:n]
            diff = [i for i in range(n) if a[i] != b[i]]
            hits = same_shape(data, secs, rows, fn)
            check(not set(hits) & set(sum(WINDOWS.values(), [])), v + ' must not match a window')
            print(f'NEGATIVE {v} vs {va:#x}: {len(fn["body"])} B (target {size} B), {len(diff)} bytes differ '
                  f'outside calls in the common prefix, matching FDEs {[hex(h) for h in hits]}')


def committed():
    return json.loads((HERE / 'records.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()


def check_committed(data, secs, rows, rec, blob):
    ends = {q['start']: q['end'] for q in rows}
    for r in rec['records']:
        body = blob[r['source_offset']:r['source_offset'] + r['source_length']]
        check(ends.get(r['start']) == r['end'] and len(body) == r['bytes'], f"{r['start']:#x} FDE extent")
        check(sha(body) == r['body_sha256'] and body == read_va(data, secs, r['start'], r['bytes']),
              f"{r['start']:#x} raw-equal")
        print(f"OK {r['start']:#x}..{r['end']:#x} {r['bytes']} B raw-equal, calls -> "
              + ', '.join(c['callee'] for c in r['calls']))
    print(f"CHECK OK: {rec['total']['windows']} windows, {rec['total']['raw_equal_bytes']}/{rec['total']['bytes']} B raw-equal")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ('--check', '--rebuild', '--write', '--negatives'):
        g.add_argument(f, action='store_true')
    a = ap.parse_args()
    data, secs, rows = base.load_target()
    if a.check:
        check_committed(data, secs, rows, *committed())
        return
    obj = build()
    if a.negatives:
        negatives(data, secs, rows, obj)
        rec, blob = committed()
        bad = bytes([blob[0] ^ 1]) + blob[1:]
        try:
            check_committed(data, secs, rows, rec, bad)
        except SystemExit as e:
            print('NEGATIVE corrupted body rejected:', e)
        else:
            raise SystemExit('FAIL: corrupted body accepted')
        return
    rec, blob = report(data, secs, rows, obj)
    if a.write:
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(blob)
    check((rec, blob) == committed(), 'rebuild differs from committed outputs')
    for r in rec['records']:
        print(f"REBUILT {r['start']:#x} " + ', '.join(f"+{c['offset']} -> {c['callee']}" for c in r['calls']))
    print(f"REBUILD OK: {rec['total']['windows']} windows, {rec['total']['raw_equal_bytes']}/{rec['total']['bytes']} B raw-equal")


if __name__ == '__main__':
    main()
