#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w3: unwind records of matched node #115 functions from their own harnesses.

The unwind comparison (../RE-002-node115-unwind-comparison) bound compiled functions only to the
.text windows registered when it ran. Many .text windows were registered later, and their FDEs and
exception tables are still open. This script finds those functions: a node FDE whose function has a
registered .text window of the same extent that compares with no non-relocation difference, and
whose FDE bytes no registered data window covers.

For each such function it builds the harness crates of the packet that registered the .text window,
with the comparison's build (compare.build: release, --offline --locked, -C save-temps, rustc
1.95.0), and reads every ELF object. A compiled function counts for an open function if

- its size is the function's size,
- its code equals the node's code outside the relocation fields (and allowed linker relaxations),
- at least compare.WEAK code bytes lie outside relocation fields, and
- its compiled unwind record (CFA program, CIE content and personality, exception table) equals the
  node's record, as unwind.cause() judges it.

For each match it keeps the FDE, its CIE and its exception table with their relocations, as they are
in the object, in the row format of RE-002's extract.py. register.py fills the link fields.

  extract.py --plan                  packets and crates by open FDE bytes, as work/unwind-data/w3-plan.tsv
  extract.py --run [--limit S] [--only PACKET...]
                                     build crates in plan order; one JSON per crate in OUT
  extract.py --variants [--limit S]  the builds that the rematch sweeps list (sweep.tsv: harness and
                                     codegen units, 'X@N' as in RE-002's extract.py), then every
                                     crate again with the rematch profile ('X@16')

OUT is work/unwind-data/w3-extract/. The node is parsed, never executed; no harness is linked or run.
"""
import argparse
import bisect
from collections import defaultdict
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compare = load('unwind_comparison', 'research/work-items/RE-002-node115-unwind-comparison/compare.py')
extract = load('unwind_extract', 'research/work-items/RE-002-node115-unwind-data-windows/extract.py')
OUT = ROOT / 'work/unwind-data/w3-extract'
PLAN = ROOT / 'work/unwind-data/w3-plan.tsv'


def registry(name, key):
    index = json.loads((ROOT / name).read_text())
    rows = list(index.get(key, []))
    for shard in index.get('shards', []):
        rows += json.loads((ROOT / shard).read_text()).get(key, [])
    return rows


def open_functions(target):
    """Start -> packet of the .text window, for every matched function whose FDE is not registered data."""
    coverage = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())['windows']
    good = {w['start']: w for w in coverage if w['target'] == 'node115' and w['relocation_qualified']
            and not w['non_relocation_difference_offsets']}
    packet = {}
    for w in registry('research/byte-windows.json', 'windows'):
        path = w.get('source', {}).get('path') or w.get('evidence') or ''
        match = re.search('research/work-items/([^/]+)', path)
        if match and w.get('target') == 'node115':
            packet[w['id']] = match[1]
    data = sorted((w['address'], w['address'] + w['size']) for w in registry('research/data-windows.json', 'data_windows')
                  if w.get('target') == 'node115' and w.get('section') == '.eh_frame')
    starts = [a for a, _ in data]
    reach, top = [], 0
    for _, b in data:
        top = max(top, b)
        reach.append(top)
    eh = target.secs['.eh_frame']
    out = {}
    for start, fde in target.fdes.items():
        w = good.get(start)
        if not w or w['end'] != fde['end'] or w['id'] not in packet:
            continue
        at = fde['fde']
        end = at + 4 + struct.unpack_from('<I', target.data, eh['offset'] + at - eh['address'])[0]
        i = bisect.bisect_left(starts, end)
        if i and reach[i - 1] > at:
            continue  # some registered data window already meets this FDE
        out[start] = packet[w['id']]
    return out


def crates(packet):
    """Harness crates of a packet: folders with a Cargo.lock and a Cargo.toml naming a [package] or a [workspace]."""
    base = ROOT / 'research/work-items' / packet
    found = []
    for manifest in sorted(base.rglob('Cargo.toml')):
        if 'target' in manifest.relative_to(base).parts or 'vendor' in manifest.relative_to(base).parts:
            continue
        text = manifest.read_text(errors='replace')
        if (manifest.parent / 'Cargo.lock').is_file() and ('[package]' in text or '[workspace]' in text):
            found.append(manifest.parent)
    return found


def plan(target):
    todo = open_functions(target)
    by_packet = defaultdict(list)
    for start, packet in todo.items():
        by_packet[packet].append(start)
    rows = []
    for packet, starts in by_packet.items():
        size = sum(compare.record_bytes(target, s)[0] for s in starts)
        rows.append((size, len(starts), packet, [str(c.relative_to(ROOT)) for c in crates(packet)]))
    rows.sort(key=lambda r: (-r[0], r[2]))
    PLAN.parent.mkdir(parents=True, exist_ok=True)
    PLAN.write_text('fde_bytes\tfunctions\tpacket\tcrates\n' + ''.join(
        f'{a}\t{b}\t{c}\t{" ".join(d) or "-"}\n' for a, b, c, d in rows))
    return todo, rows


class Matcher:
    """Stands in for the comparison ledger: compare.build() hands it the objects of one build."""

    def __init__(self, target, todo, found):
        self.target, self.found, self.rows = target, found, {}
        self.sizes = defaultdict(list)
        for start in todo:
            self.sizes[target.fdes[start]['end'] - start].append(start)
        self._masked = {}

    def masked(self, size, fields):
        key = (size, fields)
        if key not in self._masked:
            out = defaultdict(list)
            for start in self.sizes[size]:
                if start not in self.found:
                    out[compare.blank(self.target.body(start, size), fields)].append(start)
            self._masked[key] = out
        return self._masked[key]

    def add_objects(self, name, blobs, note='', seconds=0):
        functions = 0
        for blob in blobs:
            obj = unwind.Object(blob)
            for names, shndx, offset, size in obj.functions():
                if size not in self.sizes:
                    continue
                body, fields = obj.body(shndx, offset, size)
                if size - sum(width for _, width in fields) < compare.WEAK:
                    continue
                starts = [s for s in self.masked(size, fields).get(compare.blank(body, fields), ())
                          if s not in self.found and s not in self.rows]
                if not starts:
                    continue
                frame = obj.frame(shndx, offset)
                if not frame:
                    continue
                functions += 1
                for start in starts:
                    code = self.target.body(start, size)
                    if not (unwind.same_code(body, fields, code) and obj.relaxed(shndx, offset, body, code)):
                        continue
                    if unwind.cause(frame, self.target.frame(start)) != 'equal':
                        continue
                    i, pos, end, (cie_blob, cie), cie_at = obj._sites[shndx, offset]
                    data = obj.section(i)
                    row = dict(start=start, symbol=names[0], record=compare.digest(frame), fde=data[pos:end].hex(),
                               fde_relocations=extract.fields(obj, i, pos, end), cie=cie_blob.hex(),
                               cie_relocations=extract.fields(obj, i, cie_at, cie_at + len(cie_blob)), lsda=None)
                    rels = obj.relocations(i)
                    if cie['lsda_encoding'] is not None and pos + 17 in rels:
                        section, at = obj.place(rels[pos + 17])
                        length = len(frame['lsda'])
                        row.update(lsda=obj.section(section)[at:at + length].hex(),
                                   lsda_relocations=extract.fields(obj, section, at, at + length))
                    self.rows[start] = row
        return dict(harness=name, objects=len(blobs), candidates=functions, note=note, seconds=round(seconds))


def run(target, limit, only):
    began = time.time()
    todo, rows = plan(target)
    OUT.mkdir(parents=True, exist_ok=True)
    found = set()
    for path in sorted(OUT.glob('*.json')):
        found |= {r['start'] for r in json.loads(path.read_text())['records']}
    for _, _, packet, crate_list in rows:
        if only and packet not in only:
            continue
        wanted = [s for s, p in todo.items() if p == packet and s not in found]
        for crate in crate_list:
            path = OUT / (extract.slug(crate) + '.json')
            if path.exists() or not wanted:
                continue
            if time.time() - began > limit or (OUT.parent / 'STOP').exists():
                return
            matcher = Matcher(target, todo, found)
            t0 = time.time()
            try:
                result = compare.build(matcher, ROOT / crate, extract.JOBS)
            except Exception as error:  # a failed build is recorded and tried again next run
                result = dict(harness=crate, note=f'{type(error).__name__}: {error}'[:160])
            # The box is shared: keep the comparison's target folder under CAP (TARGET_CAP_GB), at the cost
            # of building dependencies again.
            if extract.size_of(compare.WORK / 'target') > extract.CAP:
                shutil.rmtree(compare.WORK / 'target', ignore_errors=True)
            found |= matcher.rows.keys()
            own = sum(s in matcher.rows for s in wanted)
            wanted = [s for s in wanted if s not in matcher.rows]
            doc = dict(result, packet=packet, found=len(matcher.rows), found_own=own,
                       seconds=round(time.time() - t0), records=[matcher.rows[s] for s in sorted(matcher.rows)])
            if result.get('note') and not matcher.rows:
                print(json.dumps({k: v for k, v in doc.items() if k != 'records'}), '(not kept)', flush=True)
                continue
            path.write_text(json.dumps(doc) + '\n')
            print(json.dumps({k: v for k, v in doc.items() if k != 'records'}), flush=True)


def variant_builds():
    """Harness builds with another profile: the sweep.tsv rows of the rematch packets, then X@16 for every crate."""
    names = []
    for sweep in sorted((ROOT / 'research/work-items').glob('*/sweep.tsv')):
        for line in sweep.read_text().splitlines()[1:]:
            harness, units = line.split('\t')[:2]
            crate = ROOT / 'research/work-items' / harness
            if not ((crate / 'Cargo.toml').is_file() and (crate / 'Cargo.lock').is_file()):
                continue
            path = str(crate.relative_to(ROOT))
            names.append(path if units in ('native', '') else f'{path}@{units}')
    for line in PLAN.read_text().splitlines()[1:]:
        names += [f'{c}@16' for c in line.split('\t')[3].split() if c != '-']
    return list(dict.fromkeys(names))


def run_variants(target, limit):
    began = time.time()
    todo, _ = plan(target)
    OUT.mkdir(parents=True, exist_ok=True)
    found = set()
    for path in sorted(OUT.glob('*.json')):
        found |= {r['start'] for r in json.loads(path.read_text())['records']}
    for name in variant_builds():
        path = OUT / (extract.slug(name) + '.json')
        if path.exists() or not (todo.keys() - found):
            continue
        if time.time() - began > limit or (OUT.parent / 'STOP').exists():
            return
        tail = extract.variant(name)[1]
        folder = OUT.parent / ('w3-target16' if tail == '16' else 'w3-target-variant' if tail else 'w3-target')
        matcher = Matcher(target, todo, found)
        t0 = time.time()
        try:
            blobs, note = extract.build(name, folder)
        except Exception as error:  # a failed build is recorded and tried again next run
            blobs, note = [], f'{type(error).__name__}: {error}'[:160]
        if (tail and tail != '16') or extract.size_of(folder) > extract.CAP:
            shutil.rmtree(folder, ignore_errors=True)
        result = matcher.add_objects(name, blobs, note, time.time() - t0)
        found |= matcher.rows.keys()
        doc = dict(result, packet=name.split('/')[2], found=len(matcher.rows), seconds=round(time.time() - t0),
                   records=[matcher.rows[s] for s in sorted(matcher.rows)])
        if note and not matcher.rows:
            print(json.dumps({k: v for k, v in doc.items() if k != 'records'}), '(not kept)', flush=True)
            continue
        path.write_text(json.dumps(doc) + '\n')
        print(json.dumps({k: v for k, v in doc.items() if k != 'records'}), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--plan', action='store_true')
    ap.add_argument('--run', action='store_true')
    ap.add_argument('--variants', action='store_true')
    ap.add_argument('--limit', type=float, default=float('inf'))
    ap.add_argument('--only', nargs='+')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.plan:
        todo, rows = plan(target)
        print(f'{len(todo)} open functions in {len(rows)} packets, '
              f'{sum(r[0] for r in rows)} FDE bytes; {sum(1 for r in rows if r[3])} packets have crates')
    if args.run:
        run(target, args.limit, set(args.only or ()))
    if args.variants:
        run_variants(target, args.limit)


if __name__ == '__main__':
    main()
