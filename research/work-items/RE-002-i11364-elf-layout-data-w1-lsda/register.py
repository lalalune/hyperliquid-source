#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w1: .gcc_except_table data windows from rebuilt exception tables.

MIT. Input: the exception tables that RE-002-node115-unwind-data-windows and
RE-011-i3922-evm-rpc-unwind-data-windows extracted from rebuilt objects (rustc 1.95.0) and checked,
but did not register (their lsda.bin and records.tsv). Nothing is read from the node except to
compare and to place the link-time fields.

For every table row:
  1. the function's registered .text window must still have the node FDE's extent;
  2. the table must sit at the LSDA address the node FDE of that function names;
  3. each type entry (offset:type-entry:slot:compiled) is reset to its compiled value and
     computed again as D - P, D the DW.ref slot recorded for it, P its place in the node;
  4. the result must equal the input bytes and the node's bytes at that address.
A Rust table is taken with the zero bytes that rustc puts after it, up to a multiple of four
(RE-002-i11364-section-link, rule 1); a table whose zero bytes the node does not have is left out.
Tables overlapping a data window of another shard are left out. The kept tables are copied, as
extracted, into this packet's lsda.bin and records.tsv, so later batches of the input packets do
not move these windows. Adjacent tables with one owner (component and dependency of the current
.text window) form one window.

  register.py              import from the input packets: lsda.bin, records.tsv, summary.json,
                           research/data-windows/elf-layout-data-w1.json and its pins
  register.py --extend     the same files again from the committed records, with those zero bytes
  register.py --check      verify every committed table against the node again; fail on any difference
  register.py --self-test  corruption controls (flipped byte, moved slot, moved table, gone window)
"""
import argparse
from bisect import bisect_left
from collections import Counter
import hashlib
import importlib.util
from itertools import accumulate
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
unwind = R.unwind

PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-layout-data-w1.json'
SECTION = '.gcc_except_table'
INPUTS = ('research/work-items/RE-002-node115-unwind-data-windows',
          'research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows')
HEADER = 'address\tbytes\tfunction\tfields\tfrom'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_inputs():
    """(packet, va, blob, function, fields) for every table row of the input packets, in file order."""
    out = []
    for packet in INPUTS:
        records = (ROOT / packet / 'records.tsv').read_text(encoding="utf-8")
        lsda = (ROOT / packet / 'lsda.bin').read_bytes()
        cursor = 0
        for line in records.splitlines()[1:]:
            section, va, size, start, _component, _dependency, fields = line.split('\t')
            if section != SECTION:
                continue
            size = int(size)
            blob = lsda[cursor:cursor + size]
            unwind.require(len(blob) == size, f'{packet}: lsda.bin short at {cursor}')
            out.append((packet, int(va, 16), blob, int(start, 16), [f.split(':') for f in fields.split(' ') if f]))
            cursor += size
        unwind.require(cursor == len(lsda), f'{packet}: lsda.bin has bytes no record names')
    return out


def read_committed():
    """The rows of this packet's records.tsv with their bytes from lsda.bin."""
    blob, out, cursor = (HERE / 'lsda.bin').read_bytes(), [], 0
    for line in (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        va, size, start, fields, packet = line.split('\t')
        size = int(size)
        out.append((packet, int(va, 16), blob[cursor:cursor + size], int(start, 16),
                    [f.split(':') for f in fields.split(' ') if f]))
        cursor += size
    unwind.require(cursor == len(blob), 'lsda.bin has bytes no record names')
    return out


def with_end(row, layout):
    """The row with the zero bytes after a Rust table."""
    node = layout.target.fdes.get(row[3])
    slot = layout.target.cies[node['cie']]['personality_slot'] if node else None
    if not slot or unwind.plain(layout.target.slots[slot]) != 'rust_eh_personality':
        return row
    return row[:2] + (R.rust_table(row[2]),) + row[3:]


def verify(row, layout, windows):
    """The current owner of a table row, or the reason it is left out."""
    packet, va, blob, start, parsed = row
    node = layout.target.fdes.get(start)
    if node is None:
        return 'no node FDE for the function'
    text = windows.get(start)
    if not text or text[0] != node['end']:
        return 'function no longer registered with this extent'
    if node['lsda'] != va:
        return 'table is not at the node FDE LSDA address'
    if not all(len(p) == 4 and p[1] == 'type-entry' for p in parsed):
        return 'unexpected table field'
    compiled = bytearray(blob)
    for offset, _, _, value in parsed:
        R.put(compiled, int(offset), int(value))
    again = R.fill_lsda(compiled, va, [(int(p[0]), int(p[2], 16)) for p in parsed])
    if again != blob:
        return 'filled fields do not reproduce the source bytes'
    if again != layout.bytes(SECTION, va, len(again)):
        return 'table differs from the node'
    return text[1:]


def other_data_windows():
    """(start, end) of every node115 data window outside this shard."""
    index = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    rows = list(index.get('data_windows', []))
    for shard in index.get('shards', []):
        if shard != SHARD:
            rows += json.loads((ROOT / shard).read_text(encoding="utf-8")).get('data_windows', [])
    rows = sorted((w['address'], w['address'] + w['size']) for w in rows
                  if w.get('target') == 'node115' and w.get('section') == SECTION)
    return [a for a, _ in rows], list(accumulate((b for _, b in rows), max))


def build(layout, windows, rows, taken, labels=None):
    """Kept rows in address order, the files of this packet, and the shard.

    `labels` maps a table address to the owner to write instead of the current one."""
    kept, left_out, seen = [], Counter(), set()
    for row in rows:
        va, size = row[1], len(row[2])
        if va in seen:
            left_out['table already taken from another input'] += 1
            continue
        if R.overlaps(taken, va, va + size):
            left_out['overlaps a data window of another shard'] += 1
            continue
        owner = verify(row, layout, windows)
        if isinstance(owner, str):
            left_out[owner] += 1
            continue
        seen.add(va)
        kept.append((row, labels[va] if labels else owner))
    kept.sort(key=lambda k: k[0][1])
    merged, offset = [], 0
    for (packet, va, blob, start, parsed), owner in kept:
        last = merged[-1] if merged else None
        if last and last['owner'] == owner and last['end'] == va:
            last['end'] += len(blob)
            last['blob'] += blob
            last['count'] += 1
        else:
            merged.append(dict(offset=offset, va=va, end=va + len(blob), blob=bytearray(blob), owner=owner,
                               count=1, first=start))
        offset += len(blob)
    entries = []
    for w in merged:
        component, dependency = w['owner']
        size = w['end'] - w['va']
        entries.append(dict(
            id=f'node115-elf-layout-w1-lsda-{w["va"]:x}', target='node115', component=component,
            **({'dependency': dependency} if dependency else {}), section=SECTION, address=w['va'],
            size=size, target_body_sha256=sha(layout.bytes(SECTION, w['va'], size)),
            source_kind='Rebuilt exception tables (rustc 1.95.0 objects), type entries computed',
            label=f'{w["count"]} exception tables from function {w["first"]:#x}',
            boundary_basis='Adjacent rebuilt exception tables of one owner',
            evidence=f'{PACKET}/records.tsv', relocations=None,
            source=dict(path=f'{PACKET}/lsda.bin', encoding='binary', offset=w['offset'],
                        length=size, body_sha256=sha(bytes(w['blob'])))))
    filled = 4 * sum(len(r[4]) for r, _ in kept)
    total = sum(len(r[2]) for r, _ in kept)
    summary = dict(
        target_sha256=unwind.SHA256, section=SECTION, section_bytes=layout.target.secs[SECTION]['size'],
        input_tables=len(rows), tables=len(kept), windows=len(entries), bytes=total,
        filled_type_entry_bytes=filled, compiled_bytes=total - filled,
        left_out=dict(sorted(left_out.items())),
        inputs=dict(Counter(r[0] for r, _ in kept)),
        owners=dict(Counter(f'{o[0]}/{o[1] or "-"}' for _, o in kept).most_common()))
    lines = [HEADER] + [f'{va:x}\t{len(blob)}\t{start:x}\t{" ".join(":".join(f) for f in parsed)}\t{packet}'
                        for (packet, va, blob, start, parsed), _ in kept]
    files = {'lsda.bin': b''.join(r[2] for r, _ in kept),
             'records.tsv': ('\n'.join(lines) + '\n').encode(),
             'summary.json': (json.dumps(summary, indent=1) + '\n').encode()}
    return files, R.compact(dict(data_windows=entries))


def index_doc():
    doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    if SHARD not in doc['shards']:
        doc['shards'].append(SHARD)
    for name in ('records.tsv', 'lsda.bin'):
        doc['evidence_sha256'][f'{PACKET}/{name}'] = sha((HERE / name).read_bytes())
    return json.dumps(doc, indent=2) + '\n'


def self_test(layout, windows, rows):
    """Each corruption must turn a reproducing table into a rejected one."""
    ended = next(r for r in (with_end(row, layout) for row in rows) if len(r[2]) > len(layout.target.frame(r[3])['lsda']) and not isinstance(verify(r, layout, windows), str))
    with_entry = next(r for r in rows if r[4] and not isinstance(verify(r, layout, windows), str))
    plain = next(r for r in rows if not isinstance(verify(r, layout, windows), str))
    flipped = bytearray(plain[2]); flipped[len(flipped) // 2] ^= 1
    p = with_entry[4][0]
    moved_slot = [[p[0], p[1], f'{int(p[2], 16) + 8:x}', p[3]]] + with_entry[4][1:]
    fn = plain[3]
    cases = {
        'flipped byte': (plain[:2] + (bytes(flipped),) + plain[3:], windows),
        'zero byte after a table changed': (ended[:2] + (ended[2][:-1] + b'\x01',) + ended[3:], windows),
        'type entry bound to another DW.ref slot': (with_entry[:4] + (moved_slot,), windows),
        'table placed 4 bytes later': (plain[:1] + (plain[1] + 4,) + plain[2:], windows),
        'function .text window gone': (plain, {k: v for k, v in windows.items() if k != fn}),
        'function .text window one byte longer': (plain, {**windows, fn: (windows[fn][0] + 1,) + windows[fn][1:]}),
    }
    for name, (row, ws) in cases.items():
        result = verify(row, layout, ws)
        unwind.require(isinstance(result, str), f'self-test: {name} was accepted')
        print(f'rejected: {name}: {result}')
    unwind.require(not isinstance(verify(plain, layout, windows), str), 'self-test: control row rejected')
    print('self-test passed: 6 corruptions rejected, uncorrupted control accepted')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--extend', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    layout, windows = R.Layout(unwind.load_target()), R.text_windows()
    if args.self_test:
        self_test(layout, windows, read_committed())
        return
    if args.check:
        rows = read_committed()
        stored = json.loads((ROOT / SHARD).read_text(encoding="utf-8"))['data_windows']
        labels, tables = {}, sorted(r[1] for r in rows)
        for w in stored:
            for va in tables[bisect_left(tables, w['address']):bisect_left(tables, w['address'] + w['size'])]:
                labels[va] = (w['component'], w.get('dependency'))
        unwind.require(len(labels) == len(set(tables)), 'a committed table has no window in the shard')
        # An owner is a label that later packets correct. Extents, bytes and pins must reproduce exactly.
        files, shard = build(layout, windows, rows, other_data_windows(), labels)
        moved = sum(verify(row, layout, windows) != labels[row[1]] for row in rows)
        summary = json.loads(files['summary.json'])
        unwind.require(summary['tables'] == len(rows) and not summary['left_out'],
                       f'committed tables no longer all reproduce: {summary["left_out"]}')
        for name, blob in files.items():
            if name != 'summary.json':
                unwind.require((HERE / name).read_bytes() == blob, f'{name} differs')
        unwind.require((ROOT / SHARD).read_text(encoding="utf-8") == shard, f'{SHARD} differs')
        doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
        unwind.require(json.loads(index_doc()) == doc, 'research/data-windows.json shard list or pins differ')
        print(f'{len(rows)} committed tables verified against the node; files, shard and pins reproduce; {moved} owners changed since')
        return
    rows = read_committed() if args.extend else read_inputs()
    files, shard = build(layout, windows, [with_end(row, layout) for row in rows], other_data_windows())
    for name, blob in files.items():
        (HERE / name).write_bytes(blob)
    (ROOT / SHARD).write_text(shard, encoding="utf-8")
    (ROOT / 'research/data-windows.json').write_text(index_doc(), encoding="utf-8")
    print(files['summary.json'].decode(), end='')


if __name__ == '__main__':
    main()
