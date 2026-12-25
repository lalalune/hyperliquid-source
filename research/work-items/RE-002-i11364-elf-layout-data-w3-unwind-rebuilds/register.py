#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w3: .eh_frame and .gcc_except_table windows from rebuilt unwind records.

MIT. Input: the records that extract.py kept from harness builds (work/unwind-data/w3-extract/),
plus this packet's committed records. The method is RE-002-node115-unwind-data-windows/register.py,
whose functions are used here unchanged with this packet's paths and shards:

  - the FDE as compiled; CIE pointer P - C (C: the node CIE with the compiled CIE's content and
    personality), pc_begin S - P (S: start of the function's registered .text window), LSDA
    pointer L - P (L: the table address the node FDE names);
  - the exception table as compiled; each type entry D - P, D the DW.ref slot that the node's
    dynamic relocations bind to the compiled entry's symbol;
  - both must equal the node's bytes; the node's bytes are never copied.

Records whose bytes meet a data window of another shard are left out. Adjacent records of one
section and owner form one window. Imports are append-only: committed records keep their order,
and new records follow them, so earlier windows keep their source offsets.

  register.py              import: committed records plus new extracted ones (W3_EXTRACT names
                           another folder of extract.py output); write fde.bin,
                           lsda.bin, records.tsv, summary.json, the two shards and their pins
  register.py --check      recompute every committed record and the shards from the committed files
  register.py --self-test  corruption controls
"""
import argparse
from collections import Counter
import importlib.util
import json
import os
import struct
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    'unwind_register', ROOT / 'research/work-items/RE-002-node115-unwind-data-windows/register.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
unwind = R.unwind

R.HERE = HERE
R.PACKET = 'research/work-items/' + HERE.name
R.EXTRACT = Path(os.environ.get('W3_EXTRACT', ROOT / 'work/unwind-data/w3-extract'))
R.SHARDS = {'.eh_frame': 'research/data-windows/elf-layout-data-w3-eh-frame.json',
            '.gcc_except_table': 'research/data-windows/elf-layout-data-w3-gcc-except-table.json'}
R.TAGS = {'.eh_frame': 'w3-fde', '.gcc_except_table': 'w3-lsda'}
R.REGISTERED = ('.eh_frame', '.gcc_except_table')


def dedupe(rows, skipped):
    """One record per address, in the given order: a later record for a taken address is left out."""
    out, seen = [], set()
    for row in rows:
        if (row[0], row[1]) in seen:
            skipped['table already given by another function of this packet'] += 1
            continue
        seen.add((row[0], row[1]))
        out.append(row)
    return out


def imported(layout, windows):
    """Committed records that still reproduce, then the new extracted ones."""
    rows, skipped = [], Counter()
    others = R.other_data_windows()
    if (HERE / 'records.tsv').exists():
        rows, _ = R.committed(layout, windows, refresh=True)
    have = {r[3] for r in rows}
    rows = [r for r in rows if not R.overlaps(others, r[1], r[1] + len(r[2]))]
    new, skipped = collect(layout, windows, others)
    # Append-only: committed records keep their order and their offsets in fde.bin and lsda.bin, so a
    # new wave adds shard lines without moving the published ones. New records follow, by address.
    rows += sorted((r for r in new if r[3] not in have), key=lambda r: (r[0], r[1]))
    return dedupe(rows, skipped), skipped


def collect(layout, windows, others):
    """R.collect, except that a record whose table another packet registered keeps its FDE."""
    rows, skipped, seen = [], Counter(), set()
    for path in sorted(R.EXTRACT.glob('*.json')):
        for row in json.loads(path.read_text())['records']:
            start = row['start']
            if start in seen:
                continue
            seen.add(start)
            made = verify(start, R.from_object(row, layout), layout, windows)
            if isinstance(made, str):
                skipped[made] += 1
                continue
            for line in made:
                if R.overlaps(others, line[1], line[1] + len(line[2])):
                    skipped[f'{line[0]} bytes registered by another packet'] += 1
                else:
                    rows.append(line)
    return rows, skipped


def verify(start, made, layout, windows):
    """A record as register.py builds it: lines for the node, or the reason it is refused."""
    text = windows.get(start)
    if not text or text[0] != layout.target.fdes[start]['end']:
        return 'function no longer registered with this extent'
    if isinstance(made, str):
        return made
    return R.lines_for(start, made, text[1:], layout)


def compiled_records(rows):
    """Function start -> the record as from_object() gives it, rebuilt from the committed rows."""
    out = {}
    for section, va, blob, start, owner, fields in rows:
        compiled = bytearray(blob)
        parsed = [f.split(':') for f in fields]
        for offset, kind, referent, value in parsed:
            R.put(compiled, int(offset), int(value))
        if section == '.eh_frame':
            out[start] = dict(fde=bytes(compiled), cie_va=int(parsed[0][2], 16), cie_pointer=int(parsed[0][3]),
                              lsda=None, entries=[])
        elif start in out:  # a table whose FDE another packet registered has no record here
            out[start].update(lsda=bytes(compiled), entries=[(int(p[0]), int(p[2], 16)) for p in parsed])
    return out


def self_test(layout, windows):
    """Each corruption of a committed record must be refused; the uncorrupted records reproduce."""
    rows, _ = R.committed(layout, windows)
    made = compiled_records(rows)
    plain = next(s for s, m in made.items() if m['lsda'] is None)
    tables = [s for s, m in made.items() if m['lsda'] is not None]
    table = next((s for s in tables if made[s]['entries']), tables[0])
    other = next(s for s in made if s != plain)
    def flip(blob, at):
        b = bytearray(blob); b[at] ^= 1
        return bytes(b)
    m, t = made[plain], made[table]
    other_cie = next(va for va in layout.cies if va != m['cie_va'])
    cases = {
        'flipped CFA program byte': (plain, dict(m, fde=flip(m['fde'], len(m['fde']) - 2)), windows),
        'flipped exception table byte': (table, dict(t, lsda=flip(t['lsda'], 0)), windows),
        'record bound to another function': (other, m, windows),
        'another node CIE': (plain, dict(m, cie_va=other_cie), windows),
        'function .text window gone': (plain, m, {k: v for k, v in windows.items() if k != plain}),
        'function .text window one byte longer': (plain, m, {**windows, plain: (windows[plain][0] + 1,) + windows[plain][1:]}),
    }
    if t['entries']:
        cases['type entry bound to the next DW.ref slot'] = (table, dict(t, entries=[(a, d + 8) for a, d in t['entries']]), windows)
    for name, (start, record, ws) in cases.items():
        try:
            result = verify(start, record, layout, ws)
        except (ValueError, KeyError, struct.error) as error:
            result = f'{type(error).__name__}: {error}'
        unwind.require(isinstance(result, str), f'self-test: {name} was accepted')
        print(f'rejected: {name}: {result}')
    for start in (plain, table):
        unwind.require(not isinstance(verify(start, made[start], layout, windows), str), 'self-test: control rejected')
    print(f'self-test passed: {len(cases)} corruptions rejected, uncorrupted controls accepted')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    layout, windows = R.Layout(unwind.load_target()), R.text_windows()
    if args.self_test:
        self_test(layout, windows)
        return
    if args.check:
        rows, stale = R.committed(layout, windows)
        summary = json.loads((HERE / 'summary.json').read_text())
        files, shards = R.outputs(layout, rows, Counter(summary['left_out']))
        for name, blob in files.items():
            unwind.require((HERE / name).read_bytes() == blob, f'{name} differs')
        for path, doc in shards.items():
            unwind.require((ROOT / path).read_text() == R.compact(doc), f'{path} differs')
        doc = json.loads((ROOT / 'research/data-windows.json').read_text())
        unwind.require(all(R.SHARDS[s] in doc['shards'] for s in R.REGISTERED), 'shards not listed')
        for name in ('records.tsv', *(R.SOURCES[s] for s in R.REGISTERED)):
            unwind.require(doc['evidence_sha256'].get(f'{R.PACKET}/{name}') == R.sha((HERE / name).read_bytes()),
                           f'{name} pin')
        others = R.other_data_windows()
        unwind.require(not any(R.overlaps(others, r[1], r[1] + len(r[2])) for r in rows), 'overlap with another shard')
        print(f'{len(rows)} committed records recomputed against the node ({stale} stale owners); '
              'files, shards and pins reproduce')
        return
    rows, skipped = imported(layout, windows)
    R.write(*R.outputs(layout, rows, skipped))
    print((HERE / 'summary.json').read_text(), end='')


if __name__ == '__main__':
    main()
