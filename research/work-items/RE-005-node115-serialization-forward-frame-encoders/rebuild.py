#!/usr/bin/env python3
"""RE-005: three node #115 first-party ForwardFrame / Body9 encoders, relocation-qualified (4,632 B).

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare committed compiled bodies with target FDE extents
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   compare negative-control functions, cross-target mismatches, and a corrupted body

Bodies stay unlinked. Call destinations, .rodata jump tables/constants, .data.rel.ro panic
locations, and .got slots (panic_const_add_overflow, memcpy) are read from the target and
verified against .eh_frame / section bounds; none is placed, so no raw-equal claim is made.
The captured binary is parsed as data, never executed.
"""
import argparse
import importlib.util
import json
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

# (lib_src, program, key, target FDE, codegen_units)
WINDOWS = [
    ('lib_size', 'forward_size', 'forward_frame_size', 0x581ec90, 4),
    ('lib_vec',  'forward_vec',  'forward_frame_vec',  0x581f160, 4),
    ('lib_size', 'body9_size',   'body9_size',         0x581dc30, 4),
]
NEGATIVES = [
    ('lib_size', 'negatives',    'neg_forward_sig_order', 0x581ec90, 4),
    ('lib_size', 'forward_size', 'forward_frame_size',    0x581f160, 4),
    ('lib_vec',  'forward_vec',  'forward_frame_vec',     0x581ec90, 4),
    ('lib_size', 'negatives',    'neg_body9_no_addr',     0x581dc30, 4),
]
PC32, PLT32, GOTPCREL = 2, 4, 9
ALLOWED_GOT = ('panic_const_add_overflow', 'memcpy')


def _classify(program: str, symbol: str, size: int) -> str | None:
    if program == 'forward_size' and size > 900 and 'ForwardFrame' in symbol and '6encode' in symbol:
        return 'forward_frame_size'
    if program == 'forward_vec' and size > 900 and 'ForwardFrame' in symbol and '6encode' in symbol:
        return 'forward_frame_vec'
    if program == 'body9_size' and size > 900 and 'Body9' in symbol and '6encode' in symbol:
        return 'body9_size'
    if program == 'negatives':
        if size > 900 and ('NegForwardFrame' in symbol or 'neg_ff' in symbol):
            return 'neg_forward_sig_order'
        if size > 900 and ('NegBody9NoAddr' in symbol or 'neg_b9' in symbol):
            return 'neg_body9_no_addr'
    return None


def build(lib_name: str, program: str, units: int) -> dict[str, dict]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        def run(*args):
            subprocess.run(['rustc', '+1.95.0', *base.FLAGS, *map(str, args)], check=True, capture_output=True, cwd=tmp)
        run('--crate-type=rlib', '--crate-name=bincode_model', '-Cembed-bitcode=yes', '-Ccodegen-units=1',
            '-o', tmp / 'libbincode_model.rlib', HERE / f'harness/{lib_name}.rs')
        run('--crate-type=bin', f'--crate-name={program}', '-Clto=thin', f'-Ccodegen-units={units}', '-Csave-temps',
            '--extern', f'bincode_model={tmp}/libbincode_model.rlib', '--out-dir', tmp, HERE / f'harness/{program}.rs')
        out = {}
        for path in sorted(tmp.glob(f'{program}.*.rcgu.o')):
            raw = path.read_bytes()
            if raw[:4] != b'\x7fELF':
                continue
            obj = Obj(raw)
            for name, kind, sec, _, size in obj.syms:
                if kind == 2 and sec and size:
                    key = _classify(program, name, size)
                    if key:
                        s = obj.sh[sec]
                        out[key] = dict(symbol=name, body=obj.data[s[4]:s[4] + s[5]], relocations=obj.rel.get(sec, []))
        return out


def fields(fn: dict) -> list[dict]:
    return [dict(offset=r['offset'], type=r['kind'], addend=r['addend'], width=4) for r in fn['relocations']]


def _section_name(secs, va: int) -> str | None:
    for s in secs:
        if s['address'] and s['address'] <= va < s['address'] + s['size']:
            return s['name']
    return None


def report(data, secs, rows, built_map):
    ends = {q['start']: q['end'] for q in rows}
    labels = {w['start']: w for w in base.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    records, blob = [], b''
    for lib_name, prog, key, va, units in WINDOWS:
        fn = built_map[(lib_name, prog, units)][key]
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
                calls.append(dict(
                    offset=r['offset'],
                    target_destination=hex(dest),
                    registry_window=w['id'] if w else None,
                ))
            elif r['type'] == PC32:
                sec = _section_name(secs, dest)
                check(sec in ('.rodata', '.data.rel.ro'), f'{key}+{r["offset"]} -> {dest:#x} unexpected section {sec}')
                other.append(dict(
                    offset=r['offset'],
                    target_destination=hex(dest),
                    section=sec,
                    operand='rodata jump table or constant' if sec == '.rodata' else 'panic location',
                ))
            else:
                check(r['type'] == GOTPCREL and any(t in src['symbol'] for t in ALLOWED_GOT),
                      f'{key}+{r["offset"]}: unexpected non-call reloc {r["type"]} {src["symbol"]}')
                sec = _section_name(secs, dest)
                check(sec == '.got', f'{key}+{r["offset"]} -> {dest:#x} expected .got, got {sec}')
                other.append(dict(
                    offset=r['offset'],
                    target_destination=hex(dest),
                    section=sec,
                    operand='GOT slot of ' + src['symbol'],
                ))
        records.append(dict(
            function=key, attribution='first-party', codegen_units=units,
            start=va, end=va + len(body), bytes=len(body),
            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
            target_body_sha256=sha(target), source_offset=len(blob), source_length=len(body),
            source_body_sha256=sha(body), relocations=rel, calls=calls, data_operands=other,
            basis=f'Complete #115 .eh_frame FDE rebuilt with rustc 1.95.0 (opt-level=3, ThinLTO, {units} CGUs), '
                  f'unlinked; {len(calls)} recorded calls and {len(other)} recorded data/GOT operands, not placed',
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
        for lib_name, prog, key, va, units in NEGATIVES:
            k = (lib_name, prog, units)
            if k not in built:
                built[k] = build(lib_name, prog, units)
            fn = built[k][key]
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
    for lib_name, prog, _, _, units in WINDOWS:
        k = (lib_name, prog, units)
        if k not in built:
            built[k] = build(lib_name, prog, units)
    rec, blob = report(data, secs, rows, built)
    if a.write:
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(blob)
    old, old_blob = committed()
    key = lambda d: [{k: v for k, v in r.items() if k not in ('calls', 'data_operands')} for r in d['records']]
    check(key(rec) == key(old) and blob == old_blob, 'rebuild differs from committed outputs')
    for r in rec['records']:
        print(f"REBUILT {r['function']} {r['start']:#x} {r['bytes']} B ({r['attribution']}): "
              + ', '.join(f"+{c['offset']}->{c['target_destination']}({c['registry_window']})" for c in r['calls']))
    print(f"REBUILD OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


if __name__ == '__main__':
    main()
