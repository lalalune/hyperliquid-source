#!/usr/bin/env python3
"""RE-005: four node #115 size-counting frontier encoders, relocation-qualified (2,151 B).

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare committed compiled bodies with target FDE extents
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   compare the negative-control functions and a corrupted body

Bodies stay unlinked. Call destinations and panic operands are read from the target and
verified against registered windows / .rela.dyn; none is placed, so no raw-equal claim is made.
The captured binary is parsed as data, never executed.
"""
import argparse
import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
spec = importlib.util.spec_from_file_location(
    'u8x32_rebuild', ITEMS / 'RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Obj, check, masked, read_va, sha, compare = base.Obj, base.check, base.masked, base.read_va, base.sha, base.compare

# (program, key, target FDE, codegen_units, attribution)
WINDOWS = [
    ('encoders',     'three_chunks', 0x2a01180, 3, 'first-party'),
    ('encoders',     'deque_peek',   0x24e82a0, 3, 'vendored'),
    ('set_record',   'set_record',   0x542c500, 3, 'vendored'),
    ('state_record', 'state_record', 0x4e09dd0, 4, 'first-party'),
]
NEGATIVES = [
    ('encoders',     'neg_three_chunks_fwd', 0x2a01180, 3),
    ('encoders',     'neg_deque_plain',      0x24e82a0, 3),
    ('set_record',   'neg_set_plain_num',    0x542c500, 3),
    ('state_record', 'neg_state_flat',       0x4e09dd0, 4),
    ('set_record',   'set_record',           0x542c500, 4),
]
PC32, PLT32, GOTPCREL = 2, 4, 9
OVERFLOW = 'panic_const_add_overflow'
UNWRAP = 'unwrap_failed'


def _classify(symbol: str) -> str | None:
    if symbol in ('three_chunks', 'neg_three_chunks_fwd', 'neg_deque_plain'):
        return symbol
    if '9DequePeek' in symbol and '6encode' in symbol:
        return 'deque_peek'
    if '6Record' in symbol and '6encode' in symbol:
        if '11PlainNumber' in symbol:
            return 'neg_set_plain_num'
        if '6Number' in symbol and '8PlainKey' not in symbol:
            return 'set_record'
    if '11StateRecord' in symbol and '6encode' in symbol:
        return 'state_record'
    if '12NegStateFlat' in symbol and '6encode' in symbol:
        return 'neg_state_flat'
    return None


def build(program: str, units: int) -> dict[str, dict]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        def run(*args):
            subprocess.run(['rustc', '+1.95.0', *base.FLAGS, *map(str, args)], check=True, capture_output=True, cwd=tmp)
        run('--crate-type=rlib', '--crate-name=size_model', '-Cembed-bitcode=yes', '-Ccodegen-units=1',
            '-o', tmp / 'libsize_model.rlib', HERE / 'harness/lib.rs')
        run('--crate-type=bin', f'--crate-name={program}', '-Clto=thin', f'-Ccodegen-units={units}', '-Csave-temps',
            '--extern', f'size_model={tmp}/libsize_model.rlib', '--out-dir', tmp, HERE / f'harness/{program}.rs')
        out = {}
        for path in sorted(tmp.glob(f'{program}.*.rcgu.o')):
            obj = Obj(path.read_bytes())
            for name, kind, sec, _, size in obj.syms:
                if kind == 2 and sec and size:
                    key = _classify(name)
                    if key:
                        s = obj.sh[sec]
                        out[key] = dict(symbol=name, body=obj.data[s[4]:s[4] + s[5]], relocations=obj.rel.get(sec, []))
        return out


def fields(fn: dict) -> list[dict]:
    return [dict(offset=r['offset'], type=r['kind'], addend=r['addend'], width=4) for r in fn['relocations']]


def report(data, secs, rows, built_by_units):
    ends = {q['start']: q['end'] for q in rows}
    labels = {w['start']: w for w in base.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    records, blob = [], b''
    for prog, key, va, units, attr in WINDOWS:
        fn = built_by_units[(prog, units)][key]
        body, rel = fn['body'], fields(fn)
        check(ends.get(va) == va + len(body), f'{key}: FDE extent {va:#x} (built {len(body)} vs target {ends.get(va, 0) - va})')
        target = read_va(data, secs, va, len(body))
        c = compare(body, target, rel)
        check(c['relocation_qualified'], f'{key}: non-relocation bytes equal ({c})')
        calls, other = [], []
        for r, src in zip(rel, fn['relocations']):
            dest = va + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0]
            if r['type'] == PLT32:
                check(dest in ends, f'{key}+{r["offset"]} -> {dest:#x} is an FDE start')
                w = labels.get(dest)
                calls.append(dict(offset=r['offset'], target_destination=hex(dest),
                                  registry_window=w['id'] if w else ('this_packet:' + hex(dest) if dest in {x[2] for x in WINDOWS} else None)))
            else:
                check(r['type'] == PC32 or (r['type'] == GOTPCREL and (OVERFLOW in src['symbol'] or UNWRAP in src['symbol'] or 'panic' in src['symbol'])),
                      f'{key}+{r["offset"]}: unexpected non-call reloc {r["type"]} {src["symbol"]}')
                other.append(dict(offset=r['offset'], target_destination=hex(dest),
                                  operand='panic location' if r['type'] == PC32 else 'GOT slot of ' + src['symbol']))
        records.append(dict(
            function=key, attribution=attr, codegen_units=units,
            start=va, end=va + len(body), bytes=len(body),
            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
            target_body_sha256=sha(target), source_offset=len(blob), source_length=len(body),
            source_body_sha256=sha(body), relocations=rel, calls=calls, panic_operands=other,
            basis=f'Complete #115 .eh_frame FDE rebuilt with rustc 1.95.0 (opt-level=3, ThinLTO, {units} CGUs), '
                  f'unlinked; {len(calls)} recorded calls and {len(other)} recorded panic operands, not placed',
        ))
        blob += body
    total = dict(
        windows=len(records),
        bytes=len(blob),
        raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records),
        relocations=sum(len(r['relocations']) for r in records),
    )
    return dict(
        target=dict(path=base.TARGET, sha256=base.SHA256),
        rustc='1.95.0 (59807616e 2026-04-14)',
        flags=base.FLAGS + ['-Clto=thin', '--crate-type=bin'],
        records=records,
        total=total,
    ), blob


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
              f"non-relocation B, {c['raw_equal_bytes']}/{c['bytes']} raw, {len(r['relocations'])} relocations")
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
    if a.negatives:
        sizes = {q['start']: q['end'] - q['start'] for q in rows}
        built = {}
        for prog, key, va, units in NEGATIVES:
            if (prog, units) not in built:
                built[(prog, units)] = build(prog, units)
            fn = built[(prog, units)][key]
            size, n = sizes[va], min(sizes[va], len(fn['body']))
            x = masked(fn['body'], fn['relocations'])[:n]
            y = masked(read_va(data, secs, va, size), fn['relocations'])[:n]
            diff = sum(p != q for p, q in zip(x, y))
            check(len(fn['body']) != size or diff, f'{key} must not match {va:#x}')
            print(f'NEGATIVE {key} ({units} units) vs {va:#x}: {len(fn["body"])} B (target {size} B), {diff} bytes differ in common prefix')
        rec, blob = committed()
        try:
            check_committed(data, secs, rows, rec, bytes([blob[0] ^ 1]) + blob[1:])
        except SystemExit as e:
            print('NEGATIVE corrupted body rejected:', e)
        else:
            raise SystemExit('FAIL: corrupted body accepted')
        return
    built = {}
    for prog, _, _, units, _ in WINDOWS:
        if (prog, units) not in built:
            built[(prog, units)] = build(prog, units)
    rec, blob = report(data, secs, rows, built)
    if a.write:
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(blob)
    old, old_blob = committed()
    key = lambda d: [{k: v for k, v in r.items() if k not in ('calls', 'panic_operands')} for r in d['records']]
    check(key(rec) == key(old) and blob == old_blob, 'rebuild differs from committed outputs')
    for r in rec['records']:
        print(f"REBUILT {r['function']} {r['start']:#x} {r['bytes']} B ({r['attribution']}): "
              + ', '.join(f"+{c['offset']}->{c['target_destination']}({c['registry_window']})" for c in r['calls']))
    print(f"REBUILD OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


if __name__ == '__main__':
    main()
