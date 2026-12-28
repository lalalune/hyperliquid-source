#!/usr/bin/env python3
"""RE-005: five node #115 encoders of block records, relocation-qualified.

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
import re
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

# (instance, target FDE); an instance is the type that is encoded.
WINDOWS = [('RowsPair', 0x2702610), ('Vec Record Bytes32', 0x5b56e10), ('Record CommittedBlock', 0x4fb65f0),
           ('Slice HashedBlock', 0x4fb5fb0), ('Vec FullBlock', 0x5b571f0)]
# Only generic code of the fork takes part in this window; the others encode record types of the node.
VENDORED = {0x5b56e10}
PROGRAMS = {'records': 4}  # program -> codegen units
NEGATIVES = [('records', 1, 'Vec Record Bytes32', 0x5b56e10), ('records', 4, 'Slice NewResultBlock', 0x4fb5fb0),
             ('records', 4, 'Vec FlatBlock', 0x5b571f0), ('records', 1, 'RowsPair', 0x2702610),
             ('records', 1, 'Record CommittedBlock', 0x4fb65f0)]
GOTPCREL = 9
# Registered labels the target destination of each call must carry, in call order.
LENGTH = 'varint_encode_u64::<VecWriter>'
RESERVE = 'reserve21do_reserve_and_handle'
HASH = '<[u8; 32] as Encode>::encode::<EncoderImpl<VecWri'
SIGNATURE, BLOCK = 'Consensus signing signature', '<Block as Encode>::encode<VecWriter>'
EXPECTED = {
    'RowsPair': ['BTreeMap<[u8; 20], signature>, VecWriter', 'VecDeque of 0x60-byte', 'BTreeMap<[u8; 20], signature>, VecWriter',
                 'VecDeque of 0x60-byte', RESERVE],
    'Vec Record Bytes32': [LENGTH, RESERVE, 'memcpy', HASH, LENGTH],
    'Record CommittedBlock': [SIGNATURE, BLOCK, '<Option<(Block, Qc)> as Encode>::encode<VecWriter>', 0x5b56e10],
    'Slice HashedBlock': [LENGTH, HASH, SIGNATURE, BLOCK, 0x5b56e10],
    'Vec FullBlock': [LENGTH, SIGNATURE, BLOCK, LENGTH, RESERVE, 'memcpy', LENGTH]}
# Target GOT slot of memcpy (R_X86_64_GLOB_DAT in .rela.dyn).
MEMCPY_SLOT = 0x64df508


ENTRIES = {'rows_pair': 'RowsPair', 'transactions': 'Vec Record Bytes32', 'block_message': 'Record CommittedBlock',
           'slice_blocks': 'Slice HashedBlock', 'vec_blocks': 'Vec FullBlock',
           'neg_slice_blocks_new_result': 'Slice NewResultBlock', 'neg_vec_blocks_flat': 'Vec FlatBlock'}


def instance(symbol):
    """Types named in an encoder symbol for the vector writer, or None. The compiler may inline an encoder into its only
    caller, an entry function of records.rs; that function then stands for the instance."""
    entry = re.search(r'5entry\d+([a-z_]+)$', symbol)
    if entry:
        return ENTRIES[entry.group(1)]
    head, found, tail = symbol.partition('6Encode6encode')
    names = re.findall(r'\d(Vec|Record|Bytes32|RowsPair|CommittedBlock|HashedBlock|NewResultBlock|FullBlock|FlatBlock)(?=I|N|E|h)', head)
    if not found or 'Buffer' not in tail or not names:
        return None
    return ('Slice ' if re.search(r'10size_modelS', head) else '') + ' '.join(names)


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
        out, wanted = {}, {w[0] for w in WINDOWS} | {n[2] for n in NEGATIVES}
        for path in sorted(tmp.glob(f'{program}.*.rcgu.o')):
            obj = Obj(path.read_bytes())
            for name, kind, section, _, size in obj.syms:
                name_of = instance(name) if kind == 2 and section and size else None
                if name_of in wanted and size > len(out.get(name_of, {'body': b''})['body']):
                    out[name_of] = obj.function('^' + re.escape(name) + '$')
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
        calls, want = [], list(EXPECTED[name])
        for r, source in zip(rel, fn['relocations']):
            dest = va + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0]
            call = dict(offset=r['offset'], target_destination=hex(dest))
            expect = want.pop(0) if want else None
            if expect == 'memcpy':
                check(r['type'] == GOTPCREL and source['symbol'] == 'memcpy' and dest == MEMCPY_SLOT, f'{name}+{r["offset"]} memcpy')
                call['operand'] = 'GOT slot of memcpy'
            elif isinstance(expect, int):
                check(r['type'] == base.PLT32 and dest == expect, f'{name}+{r["offset"]} call into this packet')
                call['operand'] = 'window of this packet'
            else:
                w = labels.get(dest)
                check(r['type'] == base.PLT32 and w and expect and expect in w['label'], f'{name}+{r["offset"]} destination label')
                call['registry_window'] = w['id']
            calls.append(call)
        check(not want, name + ': every expected call was seen')
        records.append(dict(function=name, start=va, end=va + len(body), bytes=len(body),
                            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
                            target_body_sha256=sha(target), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=rel, calls=calls,
                            attribution='vendored' if va in VENDORED else 'first-party',
                            basis='Complete #115 .eh_frame FDE rebuilt with rustc 1.95.0 (opt-level=3, ThinLTO), unlinked; '
                                  f'{len(calls)} recorded calls, not placed'))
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
    key = lambda d: [{k: v for k, v in r.items() if k not in ('calls',)} for r in d['records']]
    check(key(rec) == key(old) and blob == old_blob, 'rebuild differs from committed outputs')
    for r in rec['records']:
        print(f"REBUILT {r['function']} {r['start']:#x} {r['bytes']} B: "
              + ', '.join(f"+{c['offset']} -> {c['target_destination']} ({c.get('registry_window') or c['operand']})" for c in r['calls']))
    print(f"REBUILD OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


if __name__ == '__main__':
    main()
