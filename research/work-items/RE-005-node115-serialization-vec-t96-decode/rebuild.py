#!/usr/bin/env python3
"""RE-005: node #115 decode_vec_with::<T96> (687 B) x6, relocation-qualified rebuild.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check     compare the committed body with the six target FDEs under the recorded relocations
  rebuild.py --rebuild   recompile (cargo +1.95.0 --release --offline on harness/) and require identical outputs
  rebuild.py --write     --rebuild, then write bodies.bin and records.json

harness/: bincode_fork (copied unchanged from RE-005-i3907-serialization-drop-and-vec-decode-wave1/bincode_fork.rs),
types96 (T96([u64; 12]) and a Vec<T96>::push host, so RawVec::grow_one is reached through the GOT as in #115),
app96 (instantiates decode_vec_with::<T96, DecoderImpl<SliceReader, Configuration>>). Profile release: opt-level 3,
lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0, RUSTFLAGS=-Csave-temps. The compiled body is
read from the app96 save-temps object. Each relocation field is resolved at every #115 copy and reported with the
registry windows that start at the destination. The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-005-node115-serialization-newtype-u8x32-decode'))
from byte_progress import compare, load_registry  # noqa: E402
from rebuild import Obj, check, load_target, read_va, sha  # noqa: E402

WINDOWS = [0x232be90, 0x232c5f0, 0x232d270, 0x5825bb0, 0x5825e60, 0x5826110]
SIZE = 687


def build():
    with tempfile.TemporaryDirectory(prefix='hl-t96-') as t:
        tmp = Path(t)
        shutil.copytree(HERE / 'harness', tmp / 'ws')
        env = dict(os.environ, RUSTFLAGS='-Csave-temps')
        env.pop('RUSTC_BOOTSTRAP', None)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '-p', 'app96', '--target-dir', str(tmp / 't')],
                       cwd=tmp / 'ws', env=env, check=True, capture_output=True)
        hits = []
        for o in sorted((tmp / 't/release/deps').glob('app96-*.o')):
            ob = Obj(o.read_bytes())
            for name, typ, idx, value, size in ob.syms:
                if typ == 2 and idx and 'decode_vec_with' in name:
                    hits.append(ob.function('^' + re.escape(name) + '$'))
        check(len(hits) == 1, f'{len(hits)} decode_vec_with instances')
        f = hits[0]
        rel = [dict(offset=r['offset'], width=4, kind=r['kind'], addend=r['addend'], symbol=r['symbol']) for r in f['relocations']]
        return f['symbol'], f['body'], rel


def report(data, secs, rows, name, body, rel):
    ext = {r['start']: r['end'] for r in rows}
    reg = [w for w in load_registry(ROOT)['windows'] if w.get('target') == 'node115']
    holes = set()
    for r in rel:
        holes.update(range(r['offset'], r['offset'] + 4))
    same = [r['start'] for r in rows if r['end'] - r['start'] == len(body)
            and all(b == t for i, (b, t) in enumerate(zip(body, read_va(data, secs, r['start'], len(body)))) if i not in holes)]
    recs = []
    for va in WINDOWS:
        check(ext.get(va) == va + len(body), f'FDE extent of {va:#x} equals compiled length')
        tgt = read_va(data, secs, va, len(body))
        c = compare(body, tgt, rel)
        check(c['relocation_qualified'], f'{va:#x} non-relocation differences {c["non_relocation_difference_offsets"]}')
        fields = []
        for r in rel:
            dest = va + r['offset'] + 4 + struct.unpack_from('<i', tgt, r['offset'])[0]
            fields.append(dict(r, target_field_destination=hex(dest),
                               registered_at_destination=[w['id'] for w in reg if w['start'] == dest]))
        recs.append(dict(start=va, end=va + len(body), target_body_sha256=sha(tgt), body_sha256=sha(body),
                         source_body_sha256=sha(body), source_offset=0, source_length=len(body), compiled_symbol=name,
                         relocations=fields, bytes=c['bytes'], raw_equal_bytes=c['raw_equal_bytes'],
                         relocation_bytes=c['relocation_bytes'], equal_non_relocation_bytes=c['equal_non_relocation_bytes'],
                         non_relocation_bytes=c['non_relocation_bytes']))
    return dict(target=dict(path='artifacts/node/115/hl-node', sha256=load_target.__globals__['SHA256']),
                rustc='1.95.0 (59807616e 2026-04-14)', same_shape_fdes=[hex(v) for v in same], records=recs,
                total=dict(windows=len(recs), bytes=sum(r['bytes'] for r in recs),
                           equal_non_relocation_bytes=sum(r['equal_non_relocation_bytes'] for r in recs),
                           non_relocation_bytes=sum(r['non_relocation_bytes'] for r in recs)))


def informational(rep):
    return dict(rep, records=[dict(r, relocations=[{k: v for k, v in f.items() if k != 'registered_at_destination'}
                                                   for f in r['relocations']]) for r in rep['records']])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ('--check', '--rebuild', '--write'):
        g.add_argument(f, action='store_true')
    a = ap.parse_args()
    data, secs, rows = load_target()
    rp, bp = HERE / 'records.json', HERE / 'bodies.bin'
    if a.check:
        saved = json.loads(rp.read_text(encoding="utf-8"))
        body = bp.read_bytes()
        r0 = saved['records'][0]
        check(sha(body) == r0['body_sha256'], 'bodies.bin digest')
        rel = [{k: f[k] for k in ('offset', 'width', 'kind', 'addend', 'symbol')} for f in r0['relocations']]
        rep = report(data, secs, rows, r0['compiled_symbol'], body, rel)
        check(informational(rep) == informational(saved), 'records.json (registry ids at destinations are informational)')
    else:
        name, body, rel = build()
        rep = report(data, secs, rows, name, body, rel)
        if a.write:
            rp.write_text(json.dumps(rep, indent=1) + '\n', encoding="utf-8")
            bp.write_bytes(body)
            print('WROTE records.json bodies.bin')
        else:
            check(informational(json.loads(rp.read_text(encoding="utf-8"))) == informational(rep) and bp.read_bytes() == body,
                  'rebuild differs from committed outputs')
    print('compiled', rep['records'][0]['compiled_symbol'], len(body), 'B')
    print('same-shape FDEs (equal outside the relocation fields):', rep['same_shape_fdes'])
    for f in rep['records'][0]['relocations']:
        dests = sorted({r['relocations'][rep['records'][0]['relocations'].index(f)]['target_field_destination'] for r in rep['records']})
        print(f"  reloc +{f['offset']} kind {f['kind']} {f['symbol'] or '(local)'} -> {dests}")
    for r in rep['records']:
        call = r['relocations'][0]
        print(f"  {r['start']:#x}: {r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']} non-relocation bytes equal, "
              f"{r['raw_equal_bytes']} raw-equal; +{call['offset']} -> {call['target_field_destination']} {call['registered_at_destination']}")
    t = rep['total']
    print(f"{'CHECK' if a.check else 'REBUILD'} OK: {t['windows']} windows, {t['bytes']} B, "
          f"{t['equal_non_relocation_bytes']}/{t['non_relocation_bytes']} non-relocation bytes equal")


if __name__ == '__main__':
    main()
