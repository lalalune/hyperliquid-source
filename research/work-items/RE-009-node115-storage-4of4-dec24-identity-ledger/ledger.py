#!/usr/bin/env python3
"""One row per function of a component of node #115: code, unwind, branches and data. ledger.py [--write] [--live]

main() takes the component, so the transport ledger uses this file too. Everything in ledger.tsv is computed from #115 and committed files:
  code    raw      the registered body equals #115 in every byte
          placed   the registered body leaves its relocation fields open; the placed body in a raw-equal packet equals #115
  unwind  packet whose table calls the compiled record equal and whose digest is that of the record in #115
  calls   direct calls and jumps out of the function; each must enter an FDE or the PLT
  data    addresses in .rodata and .data.rel.ro that the code names / those inside a registered data window
"""
import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
from unwind_registry import COMPONENT_TSV_LEDGERS, frame_digest  # noqa: E402

ITEMS = ROOT / 'research/work-items'
SECTIONS = ('.rodata', '.data.rel.ro')
HEADER = 'start\tbytes\tcode\tunwind\trecord\tcalls\tdata\tregistered\tshard'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def registry(kind, key):
    """(file, entry) of every entry for #115 in the registry of code or data windows."""
    for path in [ROOT / f'research/{kind}.json', *sorted((ROOT / 'research' / kind).glob('*.json'))]:
        if path.exists():
            for row in json.loads(path.read_text()).get(key, ()):
                if row.get('target', 'node115') == 'node115':
                    yield path.name, row


def body(source, size, cache={}):
    """Registered body of a window."""
    path = ROOT / source['path']
    if path not in cache:
        raw = path.read_bytes()
        cache[path] = bytes.fromhex(raw.decode()) if source['encoding'] == 'hex' else raw
    return cache[path][source['offset']:source['offset'] + size]


def placed(packets):
    """start -> placed body, from the raw-equal packets."""
    out = {}
    for name in packets:
        data, at = (ITEMS / name / 'placed.bin').read_bytes(), 0
        for row in json.loads((ITEMS / name / 'records.json').read_text()):
            out[int(row['start'], 16)] = data[at:at + row['bytes']]
            at += row['bytes']
        require(at == len(data), f'{name}: placed.bin')
    return out


def verdicts(starts):
    """start -> {(digest, packet)} of the rows with the result equal in the tables of the unwind packets."""
    listed = {Path(row[0]).parent.name for row in COMPONENT_TSV_LEDGERS}
    out = collections.defaultdict(set)
    for folder in sorted(ITEMS.iterdir()):
        if 'unwind' not in folder.name and 'build-variants' not in folder.name and folder.name not in listed:
            continue
        for path in sorted(folder.rglob('*.tsv')):
            head, *lines = path.read_text(errors='replace').splitlines() or ['']
            names = head.split('\t')
            if not {'start', 'result', 'record'} <= set(names):
                continue
            i, j, k = (names.index(n) for n in ('start', 'result', 'record'))
            for line in lines:
                cells = line.split('\t')
                if len(cells) > max(i, j, k) and cells[j] == 'equal':
                    try:
                        start = int(cells[i], 16)
                    except ValueError:
                        continue
                    if start in starts:
                        out[start].add((cells[k], folder.name))
    return out


class Data:
    """Which addresses are inside a registered data window."""

    def __init__(self):
        rows = [r for name in ('byte-windows', 'data-windows')
                for r in byte_progress.load_registry(ROOT, f'research/{name}.json').get('data_windows', ())]
        rows = sorted((r['address'], r['address'] + r['size']) for r in rows if r.get('target') == 'node115')
        self.starts, self.ends = [a for a, _ in rows], [b for _, b in rows]

    def holds(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return i >= 0 and va < self.ends[i]


def references(engine, target, start, code):
    """(direct branch destinations out of the function, addresses in SECTIONS that it names)"""
    spans = [(s['address'], s['address'] + s['size']) for s in (target.secs[n] for n in SECTIONS)]
    out, data, at = set(), set(), 0
    for i in engine.disasm(code, start):
        at = i.address + i.size - start
        for o in i.operands:
            if o.type == 2 and (i.group(1) or i.group(2)) and not start <= o.imm < start + len(code):
                out.add(o.imm)
            elif o.type == 3 and i.reg_name(o.mem.base) == 'rip':
                va = i.address + i.size + o.mem.disp
                if any(a <= va < b for a, b in spans):
                    data.add(va)
    require(at == len(code), f'{start:#x}: disassembly stops at +{at:#x}')
    return out, data


def ledger(component, packets):
    target, engine = uc.load_target(), Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    windows = sorted(((r['start'], f, r) for f, r in registry('byte-windows', 'windows')
                      if r.get('component') == component and not r.get('dependency')), key=lambda x: x[0])
    require(len({s for s, _, _ in windows}) == len(windows), 'a function has two entries')
    filled, known, data = placed(packets), verdicts({s for s, _, _ in windows}), Data()
    plt, rows, named = target.secs['.plt'], [], {}
    for start, shard, row in windows:
        size = row['end'] - start
        require(start in target.fdes and target.fdes[start]['end'] == row['end'], f'{start:#x}: not a complete FDE')
        code = bytes(target.body(start, size))
        require(hashlib.sha256(code).hexdigest() == row['target_body_sha256'], f'{start:#x}: digest of #115')
        how = 'raw' if body(row['source'], size) == code else 'placed' if filled.get(start) == code else 'open'
        digest = frame_digest(target.frame(start))
        equal = sorted(p for d, p in known[start] if d == digest)
        calls, addresses = references(engine, target, start, code)
        for to in calls:
            require(to in target.fdes or plt['address'] <= to < plt['address'] + plt['size'],
                    f'{start:#x}: branch to {to:#x}, not an FDE start')
        named.update({va: data.holds(va) for va in addresses})
        rows.append([hex(start), size, how, equal[0] if equal else 'open', digest, len(calls), len(addresses),
                     sum(map(data.holds, addresses)), shard])
    return rows, named


def main(here, component, packets):
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='write ledger.tsv and unregistered.txt')
    ap.add_argument('--live', action='store_true', help='require that the registry still gives the committed table')
    args = ap.parse_args()
    if args.write or args.live:
        rows, named = ledger(component, packets)
        files = {'ledger.tsv': '\n'.join([HEADER, *('\t'.join(map(str, r)) for r in rows)]) + '\n',
                 'unregistered.txt': ''.join(f'{va:#x}\n' for va in sorted(named) if not named[va])}
        for name, text in files.items():
            if args.write:
                (here / name).write_text(text)
            require((here / name).read_text() == text, f'{name}: the registry gives another table')
    target = uc.load_target()
    rows = [line.split('\t') for line in (here / 'ledger.tsv').read_text().splitlines()[1:]]
    for start, size, _, _, digest, *_ in rows:
        va = int(start, 16)
        require(va in target.fdes and target.fdes[va]['end'] - va == int(size), f'{start}: extent')
        require(frame_digest(target.frame(va)) == digest, f'{start}: unwind record')
    count = collections.Counter(r[2] for r in rows)
    print(f'{len(rows)} {component} functions, {sum(int(r[1]) for r in rows)} bytes; code: ' +
          ', '.join(f'{k} {v}' for k, v in sorted(count.items())))
    print(f"unwind record equal, digest recomputed from #115: {sum(r[3] != 'open' for r in rows)}")
    print(f'direct branches out: {sum(int(r[5]) for r in rows)}, all to an FDE start or the PLT')
    missing = len((here / 'unregistered.txt').read_text().split())
    print(f'data references: {sum(int(r[6]) for r in rows)}, in a registered data window: '
          f'{sum(int(r[7]) for r in rows)}; addresses without one: {missing}')


if __name__ == '__main__':
    main(HERE, 'storage', ['RE-009-node115-storage-4of4-dec24-raw-equal-wave6'])
