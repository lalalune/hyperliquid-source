#!/usr/bin/env python3
"""RE-005: three node #115 composite VecWriter encoders, relocation-qualified.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare the committed compiled bodies with the target FDE extents
  rebuild.py --rebuild     recompile harness/encoders.rs with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   compare the neg_* functions and a corrupted body

Bodies stay unlinked. Call destinations are read from the target and reported; they are not placed.
The captured binary is parsed, never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
FORK = ITEMS / 'RE-005-node115-serialization-addr20-u64-decode/harness/bincode-fork/src/lib.rs'
spec = importlib.util.spec_from_file_location(
    'u8x32_rebuild', ITEMS / 'RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Obj, check, masked, read_va, sha, compare = base.Obj, base.check, base.masked, base.read_va, base.sha, base.compare

WINDOWS = {'vec_row_buffer': 0x5b56bf0, 'map_pair_buffer': 0x5ab7ba0, 'tail_buffer': 0x582bf00}
# Registered byte-counter siblings reproduced by the same generic source (corroboration only, no new claim).
SIBLINGS = {'vec_row_count': 0x5b56ac0, 'map_pair_count': 0x5ab7ae0}
NEGATIVES = {'vec_row_buffer': 'neg_vec_row_inline_body', 'map_pair_buffer': 'neg_map_pair_hash_last',
             'tail_buffer': 'neg_tail_endian_argument'}
# Destinations whose registered labels must agree with the compiled callee: (function, offset) -> label part.
EXPECTED = {('vec_row_buffer', 41): 'varint_encode_u64::<VecWriter>', ('vec_row_buffer', 91): 'varint_encode_u64::<VecWriter>',
            ('tail_buffer', 71): 'varint_encode_u64::<VecWriter>', ('map_pair_buffer', 26): '<[u8; 32] as Encode>::encode'}


def build():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def run(*args):
            subprocess.run(['rustc', '+1.95.0', *base.FLAGS, *map(str, args)], check=True, capture_output=True, cwd=tmp)
        run('--crate-type=rlib', '--crate-name=bincode_fork', '-Cembed-bitcode=yes',
            '-o', tmp / 'libbincode_fork.rlib', FORK)
        run('--crate-type=rlib', '--emit=obj', '-Crelocation-model=pie',
            '--extern', f'bincode_fork={tmp}/libbincode_fork.rlib', '-o', tmp / 'encoders.o', HERE / 'harness/encoders.rs')
        return Obj((tmp / 'encoders.o').read_bytes())


def fields(fn):
    return [dict(offset=r['offset'], type=r['kind'], addend=r['addend'], width=4) for r in fn['relocations']]


def report(data, secs, rows, obj):
    ends = {q['start']: q['end'] for q in rows}
    labels = {w['start']: w for w in base.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    records, blob, siblings, used = [], b'', [], set()
    for name, va in {**WINDOWS, **SIBLINGS}.items():
        fn = obj.function('^' + name + '$')
        body, rel = fn['body'], fields(fn)
        check(ends.get(va) == va + len(body), f'{name}: FDE extent {va:#x}')
        check(all(r['type'] == base.PLT32 and r['addend'] == -4 for r in rel), 'only PLT32 calls')
        target = read_va(data, secs, va, len(body))
        c = compare(body, target, rel)
        check(c['relocation_qualified'], f'{name}: non-relocation bytes equal')
        calls = []
        for r in rel:
            dest = va + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0]
            w = labels.get(dest)
            check(dest in ends, f'{dest:#x} is an FDE start')
            want = EXPECTED.get((name, r['offset']))
            used |= {(name, r['offset'])} & set(EXPECTED)
            check(want is None or (w and want in w['label']), f'{name}+{r["offset"]} destination label')
            calls.append(dict(offset=r['offset'], target_destination=hex(dest), registry_window=w and w['id']
                              if dest not in WINDOWS.values() else None))
        if name in SIBLINGS:
            siblings.append(dict(function=name, start=hex(va), bytes=len(body), registry_window=labels[va]['id']))
            continue
        records.append(dict(function=name, start=va, end=va + len(body), bytes=len(body),
                            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
                            target_body_sha256=sha(target), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=rel, calls=calls))
        blob += body
    check(used == set(EXPECTED), 'every expected destination was checked')
    total = dict(windows=len(records), bytes=len(blob), raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records),
                 relocations=sum(len(r['relocations']) for r in records))
    return dict(target=dict(path=base.TARGET, sha256=base.SHA256), rustc='1.95.0 (59807616e 2026-04-14)',
                flags=base.FLAGS + ['-Crelocation-model=pie', '--crate-type=rlib', '--emit=obj'],
                records=records, registered_siblings=siblings, total=total), blob


def committed():
    return json.loads((HERE / 'records.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()


def check_committed(data, secs, rows, rec, blob):
    ends = {q['start']: q['end'] for q in rows}
    for r in rec['records']:
        body = blob[r['source_offset']:r['source_offset'] + r['source_length']]
        check(ends.get(r['start']) == r['end'] and len(body) == r['bytes'], f"{r['start']:#x} FDE extent")
        c = compare(body, read_va(data, secs, r['start'], r['bytes']), r['relocations'])
        check(sha(body) == r['source_body_sha256'] and c['relocation_qualified'], f"{r['start']:#x} relocation-qualified")
        print(f"OK {r['start']:#x}..{r['end']:#x} {c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} "
              f"non-relocation B, {c['raw_equal_bytes']}/{c['bytes']} raw, {len(r['relocations'])} calls")
    print(f"CHECK OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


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
        sizes = {q['start']: q['end'] - q['start'] for q in rows}
        for name, neg in NEGATIVES.items():
            fn, va = obj.function('^' + neg + '$'), WINDOWS[name]
            size, n = sizes[va], min(sizes[va], len(fn['body']))
            x, y = masked(fn['body'], fn['relocations'])[:n], masked(read_va(data, secs, va, size), fn['relocations'])[:n]
            diff = sum(p != q for p, q in zip(x, y))
            check(len(fn['body']) != size or diff, neg + ' must not match')
            print(f'NEGATIVE {neg} vs {va:#x}: {len(fn["body"])} B (target {size} B), {diff} bytes differ in the common prefix')
        rec, blob = committed()
        try:
            check_committed(data, secs, rows, rec, bytes([blob[0] ^ 1]) + blob[1:])
        except SystemExit as e:
            print('NEGATIVE corrupted body rejected:', e)
        else:
            raise SystemExit('FAIL: corrupted body accepted')
        return
    rec, blob = report(data, secs, rows, obj)
    if a.write:
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(blob)
    old, old_blob = committed()
    key = lambda d: [{k: v for k, v in r.items() if k != 'calls'} for r in d['records']]
    check(key(rec) == key(old) and blob == old_blob, 'rebuild differs from committed outputs')
    for r in rec['records']:
        print(f"REBUILT {r['function']} {r['start']:#x} {r['bytes']} B: "
              + ', '.join(f"+{c['offset']} -> {c['target_destination']} ({c['registry_window'] or 'not registered'})" for c in r['calls']))
    for s in rec['registered_siblings']:
        print(f"SIBLING {s['function']} {s['start']} {s['bytes']} B also equal outside calls ({s['registry_window']})")
    print(f"REBUILD OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


if __name__ == '__main__':
    main()
