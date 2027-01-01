#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w5: jump tables of matched node #115 functions, from their own harnesses.

MIT. A consumer is a registered node115 .text window that compares with no non-relocation difference and whose
code holds a rip-relative lea into a .rodata byte that no registered data window covers. For each consumer packet
this script builds its harness crates with the unwind comparison's build (compare.build: release, --offline
--locked, rustc 1.95.0) and reads every ELF object. A compiled function serves a consumer if its size is the
window's size, its code equals the node's code outside relocation fields (and allowed linker relaxations), and at
least compare.WEAK bytes lie outside those fields.

The tables of that function are the method of RE-001-i3914-l1-shared-jump-table-data/jt.py: every complete
.rodata input section whose cells are all R_X86_64_PC32 relocations against the function's own text section, with
one lea of the function addressing its first cell. A cell's case offset (from the function start) is its symbol
value plus addend minus the cell offset minus the function offset. The node's table is the one the same lea of the
consumer addresses (placement). A table is kept when its cells, placed as start + case - table, equal the node's
bytes, and every inner lea of the section addresses the same cell in the node as in the object.

  extract.py --plan                  consumers, packets and crates, as work/jt-data/plan.tsv
  extract.py --run [--limit S] [--only PACKET...]
                                     build crates in plan order; one JSON per crate in work/jt-data/extract/
  extract.py --objects DIR RECIPE    read the objects below DIR, built by a packet's own build recipe RECIPE
                                     (for packets whose harness is generated, e.g. "match.py --build" of a packet)

The node is parsed, never executed; no harness is linked or run.
"""
import argparse
from collections import defaultdict
import bisect
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compare = load('unwind_comparison', 'research/work-items/RE-002-node115-unwind-comparison/compare.py')
w3 = load('w3_extract', 'research/work-items/RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/extract.py')
DATA = ROOT / 'work/jt-data'
OUT = DATA / 'extract'
PLAN = DATA / 'plan.tsv'
R_PC32 = 2
STT_SECTION = 3
LEAS = {bytes([rex, 0x8d, 0x05 | reg << 3]) for rex in (0x48, 0x4c) for reg in range(8)}


def registry(name, key):
    index = json.loads((ROOT / name).read_text())
    rows = list(index.get(key, []))
    for shard in index.get('shards', []):
        rows += json.loads((ROOT / shard).read_text()).get(key, [])
    return rows


class Rodata:
    """.rodata geometry of the node and the bytes registered data windows cover."""

    def __init__(self, target):
        s = target.secs['.rodata']
        self.lo, self.hi = s['address'], s['address'] + s['size']
        spans = sorted((w['address'], w['address'] + w['size']) for w in registry('research/data-windows.json', 'data_windows')
                       if w.get('target') == 'node115' and w.get('section') == '.rodata')
        self.starts, self.reach, top = [a for a, _ in spans], [], 0
        for _, b in spans:
            top = max(top, b)
            self.reach.append(top)

    def covered(self, lo, hi):
        """Whether any registered .rodata data window meets [lo, hi)."""
        i = bisect.bisect_left(self.starts, hi)
        return bool(i and self.reach[i - 1] > lo)


def matched_windows():
    """Start -> (end, window id, packet) of every node115 .text window that compares with no non-relocation difference."""
    coverage = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())['windows']
    packet = {}
    for w in registry('research/byte-windows.json', 'windows'):
        path = (w.get('source') or {}).get('path') or w.get('evidence') or ''
        match = re.search('research/work-items/([^/]+)', path)
        if match and w.get('target') == 'node115':
            packet[w['id']] = match[1]
    out = {}
    for w in coverage:
        if (w['target'] == 'node115' and w['relocation_qualified'] and not w['non_relocation_difference_offsets']
                and w['id'] in packet):
            out[w['start']] = (w['end'], w['id'], packet[w['id']])
    return out


def cells_like(target, rodata, va):
    """Bytes of the run of uncovered int32 cells at va that land in .text: only to order the plan."""
    s, t = target.secs['.rodata'], target.secs['.text']
    n = 0
    while va + 4 * n + 4 <= rodata.hi and not rodata.covered(va + 4 * n, va + 4 * n + 4):
        (v,) = struct.unpack_from('<i', target.data, s['offset'] + va + 4 * n - s['address'])
        if not t['address'] <= va + v < t['address'] + t['size']:
            break
        n += 1
    return 4 * n


def consumers(target):
    """Start -> (size, packet, estimate) of matched windows with a rip-relative lea to an uncovered .rodata byte.

    The estimate (bytes of table-like cells at those leas) orders the plan; the objects decide what a table is.
    """
    rodata, out = Rodata(target), {}
    for start, (end, _, packet) in matched_windows().items():
        code = target.body(start, end - start)
        hit, estimate = False, 0
        for at in range(len(code) - 6):
            if code[at:at + 3] in LEAS:
                va = start + at + 7 + struct.unpack_from('<i', code, at + 3)[0]
                if rodata.lo <= va < rodata.hi and not rodata.covered(va, va + 4):
                    hit = True
                    estimate += cells_like(target, rodata, va)
        if hit:
            out[start] = (end - start, packet, estimate)
    return out


def crates_below(base):
    """Folders below base with a Cargo.lock and a Cargo.toml naming a [package] or a [workspace] (as w3.crates)."""
    found = []
    for manifest in sorted(base.rglob('Cargo.toml')):
        parts = manifest.relative_to(base).parts
        if 'target' in parts or 'vendor' in parts:
            continue
        text = manifest.read_text(errors='replace')
        if (manifest.parent / 'Cargo.lock').is_file() and ('[package]' in text or '[workspace]' in text):
            found.append(manifest.parent)
    return found


def packet_crates(packet):
    """The packet's own crates, then the crates below folders of other packets that its recipe names.

    A recipe (README.md, *.sh, *.py) often builds a harness kept in another packet's folder.
    """
    base = ROOT / 'research/work-items' / packet
    out = list(w3.crates(packet))
    for path in sorted([base / 'README.md', *base.glob('*.sh'), *base.glob('*.py')]):
        if not path.is_file():
            continue
        for ref in re.findall(r'research/work-items/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', path.read_text(errors='replace')):
            folder = ROOT / ref
            while not folder.is_dir() and folder != ROOT / 'research/work-items':
                folder = folder.parent
            if folder.parent == ROOT / 'research/work-items' and folder.name != packet and folder.name.startswith('RE-'):
                found = crates_below(folder)
            elif folder != ROOT / 'research/work-items' and folder.name != packet:
                found = crates_below(folder)
            else:
                found = []
            out += [c for c in found if c not in out]
    return out


COPIES = 'research/work-items/RE-001-node115-exact-copy-registration'


def copy_origins():
    """Start -> packet of the origin window, for the copies RE-001-node115-exact-copy-registration registered.

    A copy's code equals its origin's outside relocation fields, so the origin's build serves it too.
    """
    windows, out = matched_windows(), {}
    for group in ('strict', 'differing'):
        path = ROOT / COPIES / f'{group}.json'
        if path.exists():
            for r in json.loads(path.read_text())['records']:
                for key in ('origin_start', 'twin_start'):
                    w = windows.get(r.get(key))
                    if w and w[2] != COPIES.split('/')[-1]:
                        out[r['start']] = w[2]
                        break
    return out


def plan(target):
    todo = consumers(target)
    origins = copy_origins()
    todo = {s: (size, origins.get(s, packet) if packet == COPIES.split('/')[-1] else packet, e)
            for s, (size, packet, e) in todo.items()}
    by_packet = defaultdict(list)
    for start, (_, packet, estimate) in todo.items():
        by_packet[packet].append(estimate)
    rows = sorted(((sum(e), len(e), p, [str(c.relative_to(ROOT)) for c in packet_crates(p)]) for p, e in by_packet.items()),
                  key=lambda r: (-r[0], -r[1], r[2]))
    DATA.mkdir(parents=True, exist_ok=True)
    PLAN.write_text('table_like_bytes\tconsumers\tpacket\tcrates\n' + ''.join(
        f'{a}\t{b}\t{c}\t{" ".join(d) or "-"}\n' for a, b, c, d in rows))
    return todo, rows


def tables(obj, shndx, offset, size):
    """[(lea offset, case offsets, [(inner lea offset, cell byte)])] of a compiled function, as jt.py reads them."""
    leas = defaultdict(list)
    for at, (kind, sym, add) in obj.relocations(shndx).items():
        if offset <= at < offset + size and kind == R_PC32 and sym < len(obj.syms):
            _, typ, sec, _, _ = obj.syms[sym]
            if typ == STT_SECTION and 0 < sec < len(obj.sh) and obj.section_name(sec).startswith('.rodata'):
                leas[sec].append((at - offset, add))
    out = []
    for sec, refs in leas.items():
        cells = sorted(obj.relocations(sec).items())
        if not cells or any(kind != R_PC32 for _, (kind, _, _) in cells):
            continue
        if [at for at, _ in cells] != list(range(0, 4 * len(cells), 4)) or obj.sh[sec][5] != 4 * len(cells):
            continue
        if any(sym >= len(obj.syms) or obj.syms[sym][2] != shndx for _, (_, sym, _) in cells):
            continue
        arms = [obj.syms[sym][3] + add - at - offset for at, (_, sym, add) in cells]
        refs = sorted((off - 3, add + 4) for off, add in refs)
        first = [off for off, cell in refs if cell == 0]
        if len(first) == 1:
            out.append((first[0], arms, [(off, cell) for off, cell in refs if cell]))
    return sorted(out)


def node_table(target, start, code, lea, arms, inner):
    """(table VA, equal) for a compiled table at the node consumer."""
    if code[lea:lea + 3] not in LEAS:
        return None, False
    table = start + lea + 7 + struct.unpack_from('<i', code, lea + 3)[0]
    s = target.secs['.rodata']
    if not (s['address'] <= table and table + 4 * len(arms) <= s['address'] + s['size']):
        return table, False
    at = s['offset'] + table - s['address']
    raw = target.data[at:at + 4 * len(arms)]
    placed = struct.pack(f'<{len(arms)}i', *[start + a - table for a in arms])
    inner_ok = all(code[o:o + 3] in LEAS and start + o + 7 + struct.unpack_from('<i', code, o + 3)[0] == table + cell
                   for o, cell in inner)
    return table, placed == raw and inner_ok


class Matcher:
    """Stands in for the comparison ledger: compare.build() hands it the objects of one build."""

    def __init__(self, target, todo, found):
        self.target, self.found, self.rows = target, found, {}
        self.sizes = defaultdict(list)
        for start, (size, _, _) in todo.items():
            self.sizes[size].append(start)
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
                compiled = tables(obj, shndx, offset, size)
                if not compiled:
                    continue
                functions += 1
                for start in starts:
                    code = self.target.body(start, size)
                    if not (unwind.same_code(body, fields, code) and obj.relaxed(shndx, offset, body, code)):
                        continue
                    kept = []
                    for lea, arms, inner in compiled:
                        table, equal = node_table(self.target, start, code, lea, arms, inner)
                        if equal:
                            kept.append(dict(table=table, lea_offset=lea, case_offsets=arms,
                                             inner_leas=[list(x) for x in inner]))
                    if kept:
                        self.rows[start] = dict(start=start, size=size, symbol=names[0], tables=kept)
        return dict(harness=name, objects=len(blobs), candidates=functions, note=note, seconds=round(seconds))


def run(target, limit, only):
    began = time.time()
    todo, rows = plan(target)
    OUT.mkdir(parents=True, exist_ok=True)
    found = set()
    for path in sorted(OUT.glob('*.json')):
        found |= {r['start'] for r in json.loads(path.read_text())['records']}
    compare.WORK = DATA / os.environ.get('W5_BUILD', 'build')  # its own target folder: other builds keep theirs
    for _, _, packet, crate_list in rows:
        if only and packet not in only:
            continue
        wanted = [s for s, (_, p, _) in todo.items() if p == packet and s not in found]
        for crate in crate_list:
            path = OUT / (crate.replace('/', '__') + '.json')
            if path.exists() or not wanted:
                continue
            if time.time() - began > limit or (DATA / 'STOP').exists():
                return
            matcher = Matcher(target, todo, found)
            t0 = time.time()
            try:
                result = compare.build(matcher, ROOT / crate, w3.extract.JOBS)
            except Exception as error:  # a failed build is recorded and tried again next run
                result = dict(harness=crate, note=f'{type(error).__name__}: {error}'[:160])
            if w3.extract.size_of(compare.WORK / 'target') > w3.extract.CAP:
                shutil.rmtree(compare.WORK / 'target', ignore_errors=True)
            found |= matcher.rows.keys()
            own = sum(s in matcher.rows for s in wanted)
            wanted = [s for s in wanted if s not in matcher.rows]
            doc = dict(result, packet=packet, found=len(matcher.rows), found_own=own,
                       seconds=round(time.time() - t0), records=[matcher.rows[s] for s in sorted(matcher.rows)])
            line = json.dumps({k: v for k, v in doc.items() if k != 'records'})
            if result.get('note') and not matcher.rows:
                print(line, '(not kept)', flush=True)
                continue
            path.write_text(json.dumps(doc) + '\n')
            print(line, flush=True)


def read_objects(target, folder, recipe):
    todo, _ = plan(target)
    OUT.mkdir(parents=True, exist_ok=True)
    found = set()
    for path in sorted(OUT.glob('*.json')):
        found |= {r['start'] for r in json.loads(path.read_text())['records']}
    matcher = Matcher(target, todo, found)
    t0 = time.time()
    blobs = [p.read_bytes() for p in sorted(Path(folder).rglob('*.o'))]
    blobs = [b for b in blobs if b[:4] == b'\x7fELF' and struct.unpack_from('<HH', b, 16) == (1, 62)]
    result = matcher.add_objects(recipe, blobs, '', time.time() - t0)
    packet = re.search('research/work-items/([^/ ]+)', recipe)
    doc = dict(result, packet=packet[1] if packet else recipe, found=len(matcher.rows), seconds=round(time.time() - t0),
               records=[matcher.rows[s] for s in sorted(matcher.rows)])
    (OUT / (re.sub('[^A-Za-z0-9_.-]+', '__', recipe) + '.json')).write_text(json.dumps(doc) + '\n')
    print(json.dumps({k: v for k, v in doc.items() if k != 'records'}), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--plan', action='store_true')
    ap.add_argument('--run', action='store_true')
    ap.add_argument('--limit', type=float, default=float('inf'))
    ap.add_argument('--only', nargs='+')
    ap.add_argument('--objects', nargs=2, metavar=('DIR', 'RECIPE'))
    args = ap.parse_args()
    target = unwind.load_target()
    if args.plan:
        todo, rows = plan(target)
        print(f'{len(todo)} consumers in {len(rows)} packets, {sum(r[0] for r in rows)} table-like bytes; '
              f'{sum(1 for r in rows if r[3])} packets have crates, {sum(r[0] for r in rows if r[3])} table-like bytes')
    if args.run:
        run(target, args.limit, set(args.only or ()))
    if args.objects:
        read_objects(target, *args.objects)


if __name__ == '__main__':
    main()
