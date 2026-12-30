#!/usr/bin/env python3
"""RE-003 #11363 Dec 25 wave 2: .gcc_except_table windows of registered functions, from offline rebuilds.

The method is RE-002-node115-unwind-data-windows/register.py: the table as compiled, each type entry computed as D - P from the
DW.ref slot that the compiled relocation names; the result must equal the node. The table address is the one the node FDE names.
Only tables are registered here. The compiled FDE must equal the node too, but other packets own those bytes.

  register.py FIRST SECOND  import the records that two separate runs of replay.py give alike; writes lsda.bin, records.tsv, summary.json, the shard and its pins
  register.py --check       recompute every committed record, the shard and the pins
  register.py --self-test   corruption controls
"""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'unwind_register', ROOT / 'research/work-items/RE-002-node115-unwind-data-windows/register.py')
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)
unwind, TABLE = R.unwind, '.gcc_except_table'
R.HERE, R.PACKET = HERE, 'research/work-items/' + HERE.name
R.SHARDS = {TABLE: 'research/data-windows/elf-data-11363-dec25-w2.json'}
R.SOURCES, R.TAGS, R.REGISTERED = {TABLE: 'lsda.bin'}, {TABLE: 'dec25-w2-lsda'}, (TABLE,)


def table(R, layout, start, made, owner):
    """R.lines_for, but the FDE may differ from the node in its closing DW_CFA_nop padding (4 or 8 bytes) only."""
    lines = R.lines_for(start, made, owner, layout)
    if lines != 'FDE differs after filling' or made['lsda'] is None: return lines
    node = layout.target.fdes[start]
    ours = bytearray(R.fill_fde(made['fde'], node['fde'], start, made['cie_va'], node['lsda']))
    size = 4 + int.from_bytes(layout.bytes('.eh_frame', node['fde'], 4), 'little')
    theirs = bytearray(layout.bytes('.eh_frame', node['fde'], size))
    ours[:4] = theirs[:4] = bytes(4)
    if abs(len(ours) - len(theirs)) != 4 or ours.rstrip(b'\0') != theirs.rstrip(b'\0'): return lines
    lsda = R.fill_lsda(made['lsda'], node['lsda'], made['entries'])
    if lsda != layout.bytes('.gcc_except_table', node['lsda'], len(lsda)): return 'table differs after filling'
    fields = [f'{at}:type-entry:{slot:x}:0' for at, slot in made['entries']]
    return [('.gcc_except_table', node['lsda'], lsda, start, owner, fields)]


def content(row):
    """What two builds must agree on. Symbol hashes and object digests may name the build directory, so they are not compared."""
    program = bytes.fromhex(row['fde'])[8:].rstrip(b'\0')  # without the length, the CIE pointer and the closing padding
    return program, row['lsda'], row['cie'], [(r[0], r[1], r[3]) for r in row.get('lsda_relocations', [])]


def records(folder):
    out = {}
    for path in sorted(Path(folder).rglob('*.json')):
        doc = json.loads(path.read_text(encoding="utf-8"))
        for row in doc['records'] if isinstance(doc, dict) else ():
            out[row['build'], row['start']] = row
    return out


def collect(folder, again, layout, windows):
    rows, skipped, seen, tables = [], Counter(), {}, set()
    others, second = R.other_data_windows(), records(again)
    for key, row in sorted(records(folder).items()):
        start, text = row['start'], windows.get(row['start'])
        if row['lsda'] is None or start in seen:
            continue
        if key not in second or content(second[key]) != content(row):
            skipped['not given alike by the second build'] += 1
            continue
        if not text or text[0] != layout.target.fdes[start]['end']:
            skipped['function no longer registered with this extent'] += 1
            continue
        made = R.from_object(row, layout)
        made = made if isinstance(made, str) else table(R, layout, start, made, text[1:])
        if isinstance(made, str):
            skipped[made] += 1
            continue
        line = made[-1]
        if line[1] in tables or R.overlaps(others, line[1], line[1] + len(line[2])):
            skipped['another packet or function registered this table'] += 1
            continue
        seen[start] = (row['build'], row['object'], row['symbol'])
        tables.add(line[1])
        rows.append(line)
    return sorted(rows, key=lambda r: r[1]), skipped, seen


def refused(name, action):
    try:
        action()
    except (ValueError, KeyError) as error:
        print(f'rejected: {name}: {str(error)[:90]}')
        return
    raise SystemExit(f'self-test: {name} was accepted')


def self_test(layout, windows):
    rows, _ = R.committed(layout, windows)
    def verify(row, blob=None, va=None, slots=0, owners=windows):
        section, at, data, start, _, fields = row
        unwind.require(start in owners and owners[start][0] == layout.target.fdes[start]['end'], 'function window')
        va, compiled = at if va is None else va, bytearray(blob or data)
        unwind.require(va == layout.target.fdes[start]['lsda'], 'table address')
        parsed = [f.split(':') for f in fields]
        for offset, _, _, value in parsed:
            R.put(compiled, int(offset), int(value))
        made = R.fill_lsda(compiled, va, [(int(p[0]), int(p[2], 16) + slots) for p in parsed])
        unwind.require(made == layout.bytes(section, va, len(made)), 'table differs')
    plain, typed = next(r for r in rows if not r[5]), next((r for r in rows if r[5]), None)
    for row in rows:
        verify(row)
    for name, at in (('first byte flipped', 0), ('call-site byte flipped', 5), ('last byte flipped', -1)):
        bad = bytearray(plain[2]); bad[at] ^= 1
        refused(name, lambda: verify(plain, blob=bytes(bad)))
    refused('table one word later', lambda: verify(plain, va=plain[1] + 4))
    refused('function window gone', lambda: verify(plain, owners={}))
    end = windows[plain[3]]
    refused('function window one byte longer', lambda: verify(plain, owners={plain[3]: (end[0] + 1, *end[1:])}))
    if typed:
        refused('type entry bound to the next slot', lambda: verify(typed, slots=8))
    print(f'self-test passed; {len(rows)} uncorrupted records accepted')


def main():
    layout, windows = R.Layout(unwind.load_target()), R.text_windows()
    mode = sys.argv[1]
    if mode == '--self-test':
        return self_test(layout, windows)
    if mode == '--check':
        rows, stale = R.committed(layout, windows)
        files, shards = R.outputs(layout, rows, Counter(json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))['left_out']))
        for name, blob in files.items():
            unwind.require((HERE / name).read_bytes() == blob, f'{name} differs')
        doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
        for path, shard in shards.items():
            unwind.require((ROOT / path).read_text(encoding="utf-8") == R.compact(shard), f'{path} differs')
            unwind.require(path in doc['shards'], 'shard not listed')
        for name in ('records.tsv', 'lsda.bin'):
            unwind.require(doc['evidence_sha256'][f'{R.PACKET}/{name}'] == R.sha((HERE / name).read_bytes()), f'{name} pin')
        others = R.other_data_windows()
        unwind.require(not any(R.overlaps(others, r[1], r[1] + len(r[2])) for r in rows), 'overlap with another shard')
        print(f'{len(rows)} records recomputed ({stale} with an owner that changed since)')
        return
    rows, skipped, seen = collect(mode, sys.argv[2], layout, windows)
    R.write(*R.outputs(layout, rows, skipped))
    (HERE / 'builds.tsv').write_text('function\tpacket\tobject_sha256_24\tsymbol\n' + ''.join(
        f'{s:x}\t{b}\t{o.removesuffix(".o")}\t{n}\n' for s, (b, o, n) in sorted(seen.items())), encoding="utf-8")
    print((HERE / 'summary.json').read_text(encoding="utf-8"), end='')


if __name__ == '__main__':
    main()
