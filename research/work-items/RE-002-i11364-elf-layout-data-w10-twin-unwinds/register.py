#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w10: unwind records of code twins, from the compiled records of their twins.

MIT. A twin pair is two node #115 functions whose registered .text windows name the same compiled
body: some entry of the source chain of both windows (source.body_sha256, then each prior_candidate)
has the same body SHA-256 and the windows have the same extent. One of the pair (the source) has a
committed unwind record in a rebuild packet (SOURCE_PACKETS): the FDE, CIE and exception table as
compiled. The other function's FDE and table are still open. This packet gives the open function the
source's compiled record, with the link fields computed for the open function's place, by the method
of RE-002-node115-unwind-data-windows/register.py, used unchanged:

  - the FDE as compiled; CIE pointer P - C, pc_begin S - P (S: start of the function's registered
    .text window), LSDA pointer L - P (L: the table address the node FDE names);
  - the exception table as compiled; each type entry D - P, D the same DW.ref slot;
  - both must equal the node's bytes; the node's bytes are never copied.

twins.tsv lists each function with its source function, source packet and shared body SHA-256.
--check rebuilds the source packet's compiled record and requires it to equal this packet's record.
Records whose bytes meet a data window of another shard are left out.

  register.py              import: committed records plus new twin records; write fde.bin, lsda.bin,
                           records.tsv, twins.tsv, summary.json, the two shards and their pins
  register.py --check      recompute every committed record, its twin relation and the shards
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
R.SHARDS = {'.eh_frame': 'research/data-windows/elf-layout-data-w10-eh-frame.json',
            '.gcc_except_table': 'research/data-windows/elf-layout-data-w10-gcc-except-table.json'}
R.TAGS = {'.eh_frame': 'w10-fde', '.gcc_except_table': 'w10-lsda'}
R.REGISTERED = ('.eh_frame', '.gcc_except_table')


def dedupe(rows, skipped):
    """One record per address: two functions naming one exception table keep the first."""
    out, seen = [], set()
    for row in sorted(rows, key=lambda r: (r[0], r[1])):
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
        TWINS.update(read_twins())
    have = {r[3] for r in rows}
    rows = [r for r in rows if not R.overlaps(others, r[1], r[1] + len(r[2]))]
    new, skipped = collect(layout, windows, others)
    rows += [r for r in new if r[3] not in have]
    return dedupe(rows, skipped), skipped


SOURCE_PACKETS = (
    'RE-002-node115-unwind-data-windows',
    'RE-002-i11364-sweep-unwind-data-windows',
    'RE-002-i11364-elf-layout-data-w3-unwind-rebuilds',
    'RE-002-i11364-elf-layout-data-w4-workspace-unwinds',
    'RE-002-i11364-elf-layout-data-w6-buildsh-unwinds',
    'RE-007-i3920-dex-registry-unwind-data-windows',
    'RE-011-i3918-evm-unwind-data-windows',
    'RE-011-i3922-evm-rpc-unwind-data-windows',
)
TWINS_HEADER = 'function\tsource_function\tsource_packet\tbody_sha256'


def packet_records(packet):
    """Function start -> compiled record of one rebuild packet, from its records.tsv and sources."""
    base = ROOT / 'research/work-items' / packet
    sources = {s: (base / n).read_bytes() if (base / n).exists() else b'' for s, n in R.SOURCES.items()}
    cursor, rows = Counter(), []
    for line in (base / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        section, va, size, start, component, dependency, fields = line.split('\t')
        size = int(size)
        blob = sources[section][cursor[section]:cursor[section] + size]
        unwind.require(len(blob) == size, f'{packet}: {section} source too short')
        cursor[section] += size
        rows.append((section, int(va, 16), blob, int(start, 16), None, [f for f in fields.split(' ') if f]))
    return compiled_records(rows)


def bodies():
    """Function start -> {(body SHA-256, extent)} over the source chain of its registered .text window."""
    index = json.loads(R.read('research/byte-windows.json'))
    rows = list(index.get('windows', []))
    for shard in index.get('shards', []):
        rows += json.loads(R.read(shard))['windows']
    out = {}
    for w in rows:
        if w['target'] != 'node115':
            continue
        keys, v = set(), w
        while v:
            digest = (v.get('source') or {}).get('body_sha256')
            if digest:
                keys.add((digest, w['end'] - w['start']))
            v = v.get('prior_candidate')
        out[w['start']] = keys
    return out


def sources():
    """Compiled records of every source packet, the first packet naming a function wins."""
    out = {}
    for packet in SOURCE_PACKETS:
        for start, made in packet_records(packet).items():
            out.setdefault(start, (packet, made))
    return out


TWINS = {}


def collect(layout, windows, others):
    """Twin records of open functions; the first source (by packet order, then address) that reproduces wins."""
    rows, skipped = [], Counter()
    compiled, body = sources(), bodies()
    by_body = {}
    for start in sorted(compiled):
        for key in body.get(start, ()):
            by_body.setdefault(key, []).append(start)
    taken = set()
    for packet in SOURCE_PACKETS:
        taken |= {int(l.split('\t')[3], 16) for l in
                  (ROOT / 'research/work-items' / packet / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]}
    for start in sorted(layout.target.fdes):
        if start in taken or start in compiled:
            continue
        candidates = [(key, s) for key in sorted(body.get(start, ())) for s in by_body.get(key, ()) if s != start]
        if not candidates:
            continue
        reason = None
        for key, source in candidates:
            made = verify(start, compiled[source][1], layout, windows)
            if isinstance(made, str):
                reason = made
                continue
            if any(R.overlaps(others, line[1], line[1] + len(line[2])) for line in made):
                reason = 'bytes registered by another packet'
                continue
            rows += [lsda_field(line, layout) for line in made]
            TWINS[start] = (source, compiled[source][0], key[0])
            break
        else:
            skipped[f'twin record: {reason}'] += 1
    return rows, skipped


def lsda_field(line, layout):
    """An FDE whose source's exception table another packet registered still has an LSDA pointer
    field; lines_for() names it only with the table, so it is named here as a link field."""
    section, va, blob, start, owner, fields = line
    node = layout.target.fdes[start]
    if section == '.eh_frame' and node['lsda'] is not None and not any(':lsda-pointer:' in f for f in fields):
        fields = fields + [f'17:lsda-pointer:{node["lsda"]:x}:0']
    return section, va, blob, start, owner, fields


def twins_text(rows):
    starts = sorted({r[3] for r in rows})
    return (TWINS_HEADER + '\n' + ''.join(f'{s:x}\t{TWINS[s][0]:x}\t{TWINS[s][1]}\t{TWINS[s][2]}\n'
                                          for s in starts)).encode()


_outputs = R.outputs


def outputs(layout, rows, skipped):
    """R.outputs, with this packet's source kind on every window."""
    files, shards = _outputs(layout, rows, skipped)
    for doc in shards.values():
        for w in doc['data_windows']:
            w['source_kind'] = ('Compiled unwind records of a code twin (registered .text windows with the same '
                                'compiled body), link fields computed')
            w['boundary_basis'] = 'Adjacent twin records of one owner'
    return files, shards


R.outputs = outputs


def read_twins():
    out = {}
    for line in (HERE / 'twins.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        start, source, packet, digest = line.split('\t')
        out[int(start, 16)] = (int(source, 16), packet, digest)
    return out


def doc_pin(name):
    doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    return doc['evidence_sha256'].get(f'{R.PACKET}/{name}') == R.sha((HERE / name).read_bytes())


def check_twins(rows, layout, twins=None):
    """Every committed record is its twin's compiled record, and the two windows share the body."""
    twins, body = twins or read_twins(), bodies()
    mine = compiled_records(rows)
    unwind.require(set(twins) == set(mine), 'twins.tsv and records.tsv name other functions')
    cache = {}
    for start, (source, packet, digest) in twins.items():
        unwind.require(packet in SOURCE_PACKETS, f'{start:x}: unknown source packet')
        if packet not in cache:
            cache[packet] = packet_records(packet)
        unwind.require(source in cache[packet], f'{start:x}: source record gone')
        size = layout.target.fdes[start]['end'] - start
        unwind.require((digest, size) in body.get(start, ()) and (digest, size) in body.get(source, ()),
                       f'{start:x}: windows do not share the compiled body')
        theirs, ours = cache[packet][source], mine[start]
        unwind.require(all(theirs[k] == ours[k] for k in ('fde', 'cie_va', 'cie_pointer', 'lsda', 'entries')),
                       f'{start:x}: record is not the source compiled record')
    return len(twins)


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
    other = next(s for s in made if s != plain and made[s]['fde'] != made[plain]['fde'])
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
    # The twin relation: a wrong source function, source packet or body digest must fail check_twins().
    twins = read_twins()
    first, stranger = next((a, b) for a in sorted(twins) for b in sorted(twins)
                           if twins[a][1] == twins[b][1] and made[a]['fde'] != made[b]['fde'])
    source, packet, digest = twins[first]
    relation = {
        'twin bound to a source with another compiled record': (twins[stranger][0], packet, digest),
        'twin bound to another source packet': (source, next(p for p in SOURCE_PACKETS if p != packet), digest),
        'twin with another body digest': (source, packet, '0' * 64),
    }
    for name, entry in relation.items():
        try:
            check_twins(rows, layout, {**twins, first: entry})
            result = None
        except (ValueError, KeyError) as error:
            result = f'{type(error).__name__}: {error}'
        unwind.require(result is not None, f'self-test: {name} was accepted')
        print(f'rejected: {name}: {result}')
    check_twins(rows, layout)
    print(f'self-test passed: {len(cases) + len(relation)} corruptions rejected, uncorrupted controls accepted')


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
        summary = json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))
        files, shards = R.outputs(layout, rows, Counter(summary['left_out']))
        for name, blob in files.items():
            unwind.require((HERE / name).read_bytes() == blob, f'{name} differs')
        for path, doc in shards.items():
            unwind.require((ROOT / path).read_text(encoding="utf-8") == R.compact(doc), f'{path} differs')
        doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
        unwind.require(all(R.SHARDS[s] in doc['shards'] for s in R.REGISTERED), 'shards not listed')
        for name in ('records.tsv', *(R.SOURCES[s] for s in R.REGISTERED)):
            unwind.require(doc['evidence_sha256'].get(f'{R.PACKET}/{name}') == R.sha((HERE / name).read_bytes()),
                           f'{name} pin')
        others = R.other_data_windows()
        unwind.require(not any(R.overlaps(others, r[1], r[1] + len(r[2])) for r in rows), 'overlap with another shard')
        pairs = check_twins(rows, layout)
        TWINS.update(read_twins())
        unwind.require((HERE / 'twins.tsv').read_bytes() == twins_text(rows), 'twins.tsv differs')
        unwind.require(doc_pin('twins.tsv'), 'twins.tsv pin')
        print(f'{pairs} twin pairs: each record is its source compiled record over a shared body')
        print(f'{len(rows)} committed records recomputed against the node ({stale} stale owners); '
              'files, shards and pins reproduce')
        return
    rows, skipped = imported(layout, windows)
    files, shards = R.outputs(layout, rows, skipped)
    files['twins.tsv'] = twins_text(rows)
    R.write(files, shards)
    doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    doc['evidence_sha256'][f'{R.PACKET}/twins.tsv'] = R.sha(files['twins.tsv'])
    (ROOT / 'research/data-windows.json').write_text(json.dumps(doc, indent=2) + '\n', encoding="utf-8")
    print((HERE / 'summary.json').read_text(encoding="utf-8"), end='')


if __name__ == '__main__':
    main()
