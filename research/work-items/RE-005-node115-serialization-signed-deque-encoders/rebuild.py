#!/usr/bin/env python3
"""RE-005: six node #115 encoders of a signed deque, relocation-qualified.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare the committed compiled bodies with the target FDE extents
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 and require identical outputs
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
spec = importlib.util.spec_from_file_location(
    'u8x32_rebuild', ITEMS / 'RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Obj, check, masked, read_va, sha, compare = base.Obj, base.check, base.masked, base.read_va, base.sha, base.compare

# (function, target FDE); the two FDEs of size_deque, and those of vec_deque, are equal outside their relocation fields.
WINDOWS = [('size_deque', 0x5827930), ('size_deque', 0x5827ae0), ('vec_deque', 0x5827110), ('vec_deque', 0x5827760),
           ('ordered_deque_peek', 0x24e84c0), ('ordered_deque_take', 0x24e8690)]
PROGRAMS = {'deques': 16}  # program -> codegen units
NEGATIVES = [('deques', 16, 'neg_size_deque_plain', 0x5827930), ('deques', 16, 'neg_size_deque_peek', 0x5827930),
             ('deques', 16, 'neg_vec_deque_plain', 0x5827110), ('deques', 16, 'neg_vec_deque_peek', 0x5827110),
             ('deques', 16, 'neg_ordered_deque_plain', 0x24e84c0), ('deques', 16, 'ordered_deque_take', 0x24e84c0),
             ('deques', 16, 'neg_ordered_deque_plain', 0x24e8690), ('deques', 16, 'ordered_deque_peek', 0x24e8690)]
PC32, GOTPCREL = 2, 9
OVERFLOW = 'panic_const_add_overflow'
# Registered labels the target destination of each call must carry, in call order.
ORDERED = ['varint_encode_u64', 'encode_u8_array::<20, VecWriter>', '<(U256, U256, &u8) as bincode::Encode>::encode']
EXPECTED = {'size_deque': ['varint_encode_usize::<SizeWriter>', '<Signature as Encode>::encode<SizeWriter>'],
            'vec_deque': ['varint_encode_u64::<VecWriter>', 'Consensus signing signature', 'reserve21do_reserve_and_handle'],
            'ordered_deque_peek': ORDERED, 'ordered_deque_take': ORDERED}


def build(program, units):
    """Compile one harness program with ThinLTO and return its functions."""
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
            for name, kind, section, _, size in obj.syms:
                if kind == 2 and section and size and not name.startswith('_'):
                    out[name] = obj.function('^' + name + '$')
        return out


def fields(fn):
    return [dict(offset=r['offset'], type=r['kind'], addend=r['addend'], width=4) for r in fn['relocations']]


def report(data, secs, rows, functions):
    ends = {q['start']: q['end'] for q in rows}
    labels = {w['start']: w for w in base.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    records, blob = [], b''
    for name, va in WINDOWS:
        fn = functions[name]
        body, rel = fn['body'], fields(fn)
        check(ends.get(va) == va + len(body), f'{name}: FDE extent {va:#x}')
        target = read_va(data, secs, va, len(body))
        c = compare(body, target, rel)
        check(c['relocation_qualified'], f'{name}: non-relocation bytes equal')
        calls, other, want = [], [], list(EXPECTED[name])
        for r, source in zip(rel, fn['relocations']):
            dest = va + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0]
            if r['type'] == base.PLT32:
                w = labels.get(dest)
                check(w and want and want.pop(0) in w['label'], f'{name}+{r["offset"]} destination label')
                calls.append(dict(offset=r['offset'], target_destination=hex(dest), registry_window=w['id']))
            else:
                check(r['type'] == PC32 or r['type'] == GOTPCREL and OVERFLOW in source['symbol'], 'panic operands only')
                other.append(dict(offset=r['offset'], target_destination=hex(dest),
                                  operand='panic location' if r['type'] == PC32 else 'GOT slot of ' + OVERFLOW))
        check(not want, name + ': every expected call was seen')
        records.append(dict(function=name, start=va, end=va + len(body), bytes=len(body),
                            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
                            target_body_sha256=sha(target), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=rel, calls=calls, panic_operands=other,
                            basis='Complete #115 .eh_frame FDE rebuilt with rustc 1.95.0 (opt-level=3, ThinLTO), unlinked; '
                                  f'{len(calls)} recorded calls and {len(other)} recorded panic operands, not placed'))
        blob += body
    total = dict(windows=len(records), bytes=len(blob), raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records),
                 relocations=sum(len(r['relocations']) for r in records))
    return dict(target=dict(path=base.TARGET, sha256=base.SHA256), rustc='1.95.0 (59807616e 2026-04-14)',
                flags=base.FLAGS + ['-Clto=thin', '--crate-type=bin'], codegen_units=PROGRAMS,
                records=records, total=total), blob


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
        for program, units, name, va in NEGATIVES:
            if (program, units) not in built:
                built[program, units] = build(program, units)
            fn = built[program, units][name]
            size, n = sizes[va], min(sizes[va], len(fn['body']))
            x, y = masked(fn['body'], fn['relocations'])[:n], masked(read_va(data, secs, va, size), fn['relocations'])[:n]
            diff = sum(p != q for p, q in zip(x, y))
            check(len(fn['body']) != size or diff, name + ' must not match')
            print(f'NEGATIVE {name} ({units} units) vs {va:#x}: {len(fn["body"])} B (target {size} B), '
                  f'{diff} bytes differ in the common prefix')
        rec, blob = committed()
        try:
            check_committed(data, secs, rows, rec, bytes([blob[0] ^ 1]) + blob[1:])
        except SystemExit as e:
            print('NEGATIVE corrupted body rejected:', e)
        else:
            raise SystemExit('FAIL: corrupted body accepted')
        return
    functions = {}
    for program, units in PROGRAMS.items():
        functions.update(build(program, units))
    rec, blob = report(data, secs, rows, functions)
    if a.write:
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(blob)
    old, old_blob = committed()
    key = lambda d: [{k: v for k, v in r.items() if k not in ('calls', 'panic_operands')} for r in d['records']]
    check(key(rec) == key(old) and blob == old_blob, 'rebuild differs from committed outputs')
    for r in rec['records']:
        print(f"REBUILT {r['function']} {r['start']:#x} {r['bytes']} B: "
              + ', '.join(f"+{c['offset']} -> {c['target_destination']} ({c['registry_window']})" for c in r['calls']))
    print(f"REBUILD OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


if __name__ == '__main__':
    main()
