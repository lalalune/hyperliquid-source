#!/usr/bin/env python3
"""Pass 4: join the partition, the comparisons and the window registry into the result tables."""
import bisect
import collections
import hashlib
import json
import lzma
from pathlib import Path
import pickle
import re
import struct
import subprocess

import partition
import scan

HERE = Path(__file__).resolve().parent
SECTIONS = ('.rodata', '.data.rel.ro', '.data')
# Data already compared with a build before this packet: start, end, packet.
PRIOR = [
    (0x481928, 0x482150, 'RE-015-node115-constants-cgu-data-identity'),
    (0x64111d8, 0x6411450, 'RE-015-node115-constants-cgu-data-identity'),
    (0x6410ce8, 0x64111d8, 'RE-015-node115-constants-cgu-data-identity'),
    (0x4671d0, 0x467448, 'RE-015-i3909-static-config-factor-and-predicates'),
    (0x63f8788, 0x63f8c78, 'constants-static-name-flow-115 (names read, not compared with a build)'),
    (0x940c50, 0x940d18, 'RE-001-i11363-w47-fork-hardfork-name-tables'),
    (0x64be9c8, 0x64bea90, 'RE-001-i11363-w47-fork-hardfork-name-tables'),
    (0x64da4c0, 0x64df190, 'RE-001-i11363-w17-jemalloc-descriptor-bytes (81 objects, 18,736 bytes of this range)'),
    (0x64f06c0, 0x64f0718, 'RE-001-i11363-w45-static-config-object'),
    (0x94480c, 0x94486c, 'RE-001-i11363-w27-decimal-scale-thresholds'),
    (0x944898, 0x944930, 'RE-001-i11363-w27-decimal-scale-thresholds'),
    *((a, a + 40, 'RE-001-i11363-w27-decimal-scale-thresholds') for a in (0x9447a4, 0x9447e4, 0x94486c, 0x9449cc, 0x9449f4)),
]
PADDING = ('alignment zeros',)


def merged():
    """Best result per node range over all builds, and best verdict per node function."""
    import compare
    ranges, functions, builds = {}, {}, []
    for path in sorted((scan.CACHE / 'compare').glob('*.pickle')):
        data = pickle.loads(path.read_bytes())
        builds.append(data['tag'])
        for key, row in data['ranges'].items():
            old = ranges.get(key)
            if old is None or compare.RANK[row[0]] > compare.RANK[old[0][0]]:
                ranges[key] = (row, data['tag'])
        for va, row in data['functions'].items():
            old = functions.get(va)
            if old is None or (compare.RANK[row[0]], -row[2]) > (compare.RANK[old[0][0]], -old[0][2]):
                functions[va] = (row, data['tag'])
    native = pickle.loads((scan.CACHE / 'native.pickle').read_bytes())['found']
    for key, row in native.items():
        if key not in ranges or ranges[key][0][0] != 'equal':
            ranges[key] = (('equal', 'rodata', 0, 0, 0, 0, 0, bytes.fromhex(row['sha256'])), f"native:{row['crate']}")
    return ranges, functions, builds, native


def label(window):
    return '(uncompared function)' if window is None else window.get('dependency') or window['component']


class Graph:
    """Which functions reach each data object, directly, through .got, or through another object."""

    def __init__(self, part, windows):
        node, cache = part.node, part.cache
        self.part = part
        self.starts = [o[0] for o in part.objects]
        self.functions = cache['funcs']
        self.labels = [label(windows.get(s)) if fde else '(code without unwind entry)' for s, _, fde in self.functions]
        got = node.by['.got']
        self.users = [set() for _ in part.objects]
        lows = [part.spans[s] for s in SECTIONS]
        inside = lambda va: any(lo <= va < hi for lo, hi in lows)
        for fn, _, target, _, _ in zip(*[iter(cache['refs'])] * 5):
            if got['address'] <= target < got['address'] + got['size']:
                row = part.rel.get(target)
                if row is None or row[1]:
                    continue
                target = row[2]
            if inside(target):
                i = self.at(target)
                if i is not None:
                    self.users[i].add(fn)
        edges = collections.defaultdict(set)
        for slot, (_, name, value) in part.rel.items():
            if name or not inside(slot) or not inside(value):
                continue
            a, b = self.at(slot), self.at(value)
            if a is None or b is None:
                continue
            edges[a].add(b)
            if slot & 7 == 0 and part.is_slice(slot):
                end, j = value + part.word(slot + 8), b
                while j < len(self.starts) and self.starts[j] < end:
                    edges[a].add(j)
                    j += 1
        # pieces of one pointer-section record: nothing refers to them, so they belong to the piece before
        for name in ('.data.rel.ro', '.data'):
            referred = set(part.starts(name))
            lo, hi = part.spans[name]
            for i in range(bisect.bisect_left(self.starts, lo) + 1, bisect.bisect_left(self.starts, hi)):
                if self.starts[i] not in referred:
                    edges[i - 1].add(i)
        work = collections.deque(i for i, u in enumerate(self.users) if u and i in edges)
        while work:
            a = work.popleft()
            for b in edges[a]:
                if not self.users[a] <= self.users[b]:
                    self.users[b] |= self.users[a]
                    if b in edges:
                        work.append(b)

    def at(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return i if i >= 0 and va < self.part.objects[i][1] else None


def main():
    node = scan.Node()
    part = partition.Partition(node, scan.load()).run()
    coverage = json.loads((scan.ROOT / 'research/catalogue/byte-coverage.json').read_text())
    windows = {w['start']: w for w in coverage['windows']}
    ranges, functions, builds, native = merged()
    codes = {'callee': 1, 'open': 2, 'equal': 3}
    status = {s: bytearray(b - a) for s, (a, b) in part.spans.items()}
    for rank in ('callee', 'open', 'equal'):
        for (va, size), (row, _) in ranges.items():
            if row[0] != rank:
                continue
            for s, (a, b) in part.spans.items():
                if a <= va < b:
                    end = min(va + size, b)
                    if rank == 'equal':
                        status[s][va - a:end - a] = b'\3' * (end - va)
                    else:
                        old = status[s][va - a:end - a]
                        status[s][va - a:end - a] = bytes(max(x, codes[rank]) for x in old)

    def counts(start, end):
        s, (a, _) = next((s, r) for s, r in part.spans.items() if r[0] <= start < r[1])
        piece = status[s][start - a:end - a]
        return [piece.count(i) for i in range(4)]

    graph = Graph(part, windows)
    kinds = collections.defaultdict(lambda: collections.Counter())
    owners = collections.defaultdict(collections.Counter)
    jump = collections.Counter()
    rows = []
    for i, (start, end, kind) in enumerate(part.objects):
        section = node.section(start)
        size, (none, callee, opened, equal) = end - start, counts(start, end)
        k = kinds[section, kind]
        k['objects'] += 1
        k['bytes'] += size
        k['equal'] += equal
        k['callee'] += callee
        k['open'] += opened
        names = sorted({graph.labels[f] for f in graph.users[i]})
        if kind in PADDING:
            names = ['(padding)']
        elif not names:
            names = ['(no reference found)']
        rows.append((start, size, kind, equal, '+'.join(names) if len(names) <= 4 else f'{len(names)} owners'))
        closed = not any(n.startswith('(') for n in names)
        for n in names:
            o = owners[n]
            mode = 'exclusive' if len(names) == 1 else 'shared'
            o[f'{mode}_bytes'] += size
            o[f'{mode}_equal'] += equal
            o[f'{mode}_objects'] += 1
            if mode == 'shared' and closed:
                o['shared_closed_bytes'] += size
        if kind == 'jump table':
            owner = 'registered' if not names[0].startswith('(') else 'not registered'
            jump[owner, 'bytes'] += size
            jump[owner, 'equal'] += equal
    # every rebuilt function pair that contradicts the data of the node
    leads = []
    for va, (row, tag) in functions.items():
        if row[0] == 'different' and row[3] >= 64 and va in windows:
            w = windows[va]
            reasons = row[5] if len(row) > 5 else []
            main = next((r for r in reasons if not r[0].startswith('location')), reasons[0] if reasons else ('', '', ''))
            leads.append((row[3], va, row[1], row[2], label(w), w['id'], w['label'][:120], row[4][:120], tag,
                          '; '.join(sorted({r[0] for r in reasons})), main[1], main[2]))
    leads.sort(reverse=True)
    out = {'target_sha256': scan.SHA256,
           'registry_commit': subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=scan.ROOT, capture_output=True, text=True).stdout.strip(),
           'registry_windows': len(windows), 'builds': builds, 'sections': {}, 'jump_tables': {' '.join(k): v for k, v in jump.items()}}
    for s, (a, b) in part.spans.items():
        table = {k[1]: dict(v) for k, v in sorted(kinds.items(), key=lambda x: -x[1]['bytes']) if k[0] == s}
        out['sections'][s] = {'bytes': b - a, 'equal': status[s].count(3), 'callee': status[s].count(1), 'open': status[s].count(2), 'kinds': table,
                              'no_rule_bytes': b - a - sum(v['bytes'] for v in table.values())}
    verdicts = collections.Counter()
    for va, (row, _) in functions.items():
        if row[1]:
            verdicts['registered' if va in windows else 'not registered', row[0]] += 1
    out['functions_with_data_paired'] = {' '.join(k): v for k, v in sorted(verdicts.items())}
    rela = collections.Counter()
    for slot, (typ, name, _) in part.rel.items():
        s = node.section(slot)
        if s in status:
            st = ('not compared', 'object equal, a callee differs', 'object equal, a pointer open', 'in an equal object')[
                status[s][slot - part.spans[s][0]]]
        else:
            st = 'slot accounted by earlier packets'
        rela[f'{s}: {st}'] += 24
    out['rela_bytes_by_slot'] = dict(sorted(rela.items()))
    out['prior'] = [{'start': hex(a), 'end': hex(b), 'packet': p, 'equal_here': counts(a, b)[3], 'bytes': b - a} for a, b, p in PRIOR]
    out['owners'] = {k: dict(v) for k, v in sorted(owners.items(), key=lambda x: -x[1]['exclusive_bytes'])}
    # objects an earlier packet already names by address (its README decides what was shown)
    mentions, starts = collections.defaultdict(set), {o[0]: i for i, o in enumerate(part.objects)}
    for path in sorted((scan.ROOT / 'research/work-items').glob('*/README.md')):
        if path.parent != HERE:
            for word in set(re.findall(r'0x[0-9a-f]{6,7}\b', path.read_text(errors='replace'))):
                if int(word, 16) in starts:
                    mentions[starts[int(word, 16)]].add(path.parent.name)
    out['named_by_earlier_packets'] = {'objects': len(mentions), 'bytes': sum(part.objects[i][1] - part.objects[i][0] for i in mentions),
                                       'packets': len(set().union(*mentions.values())) if mentions else 0}
    # .got: whose code loads each slot, and what it leads to
    got, users = node.by['.got'], collections.defaultdict(set)
    for fn, _, target, _, _ in zip(*[iter(part.cache['refs'])] * 5):
        if got['address'] <= target < got['address'] + got['size']:
            users[target].add(fn)
    slots = collections.Counter()
    for slot in range(got['address'], got['address'] + got['size'], 8):
        _, name, value = part.rel[slot]
        section = 'import' if name else node.section(value)
        if section == '.text':
            section = 'registered function' if value in windows else 'uncompared function'
        known = users[slot] and not any(graph.labels[f].startswith('(') for f in users[slot])
        slots[f"{section}; {'every user registered' if known else 'some user uncompared' if users[slot] else 'no direct user'}"] += 8
    out['got_bytes'] = dict(sorted(slots.items()))
    # rebuilt functions with equal data that the registry does not hold
    sizes = {a: b - a for a, b, _ in part.cache['funcs']}
    with (HERE / 'unregistered.tsv').open('w') as handle:
        handle.write('address\tbytes\tdata_references\tcompiled_symbol\tbuild\n')
        extra = [(va, row, tag) for va, (row, tag) in sorted(functions.items())
                 if row[0] == 'equal' and row[1] and row[3] >= 16 and va not in windows]
        for va, row, tag in extra:
            handle.write(f'{va:#x}\t{sizes[va]}\t{row[1]}\t{row[4][:110]}\t{tag}\n')
    out['unregistered_with_equal_data'] = {'functions': len(extra), 'bytes': sum(sizes[va] for va, _, _ in extra)}
    # do the boundaries decided from the target agree with the extents of compiled objects?
    check = collections.Counter()
    for (va, size), (row, tag) in ranges.items():
        if row[0] != 'equal' or tag.startswith('native') or not any(a <= va < b for a, b in part.spans.values()):
            continue
        i = bisect.bisect_right(graph.starts, va) - 1
        j = bisect.bisect_left(graph.starts, va + size) - 1
        touched = part.objects[i:j + 1]
        section = node.section(va)
        group = f"{section} {'jump table' if row[2] else 'other'}"
        exact = touched and touched[0][0] == va and touched[-1][1] == va + size
        check[group, 'compiled objects'] += 1
        check[group, 'both ends on a boundary'] += bool(exact)
        if row[2]:
            check[group, 'bytes'] += size
            check[group, 'bytes found by the target-only rule'] += sum(
                min(e, va + size) - max(s, va) for s, e, k in touched if k == 'jump table')
            check[group, 'found past the compiled end'] += sum(max(0, e - va - size) for s, e, k in touched if k == 'jump table')
    out['boundary_check'] = {f'{a}: {b}': v for (a, b), v in sorted(check.items())}
    # compact tables
    names = sorted({t for _, t in ranges.values()})
    kept, total = [], hashlib.sha256()
    for (va, size), (row, tag) in sorted(ranges.items()):
        if row[0] == 'equal':
            kept.append(f"{va:x}\t{size}\t{names.index(tag)}\t{row[6]:x}")
            total.update(struct.pack('<QQ', va, size) + row[7])
    out['equal_ranges'], out['equal_ranges_sha256'], out['range_sources'] = len(kept), total.hexdigest(), names
    (HERE / 'equal-ranges.tsv.xz').write_bytes(lzma.compress('\n'.join(kept).encode() + b'\n', preset=9 | lzma.PRESET_EXTREME))
    text = '\n'.join(f'{a:x}\t{b}\t{c}\t{d}\t{e}' for a, b, c, d, e in rows)
    (HERE / 'objects.tsv.xz').write_bytes(lzma.compress(text.encode() + b'\n', preset=9 | lzma.PRESET_EXTREME))
    # a source position alone differs when the build has another release of the crate: grouped, with one example
    other, names = collections.defaultdict(list), []
    for r in leads:
        if r[9] and all(x.startswith('location') for x in r[9].split('; ')):
            other[r[10], r[11]].append(r)
        else:
            names.append(r)
    with (HERE / 'contradictions.tsv').open('w') as handle:
        handle.write('compared_bytes\taddress\tdata_references\tcontradicting\towner\twindow\tlabel\tcompiled_symbol\tbuild\treasons\tcompiled_data\tnode_data\n')
        for r in names:
            handle.write('\t'.join([str(r[0]), hex(r[1]), *map(str, r[2:])]) + '\n')
    with (HERE / 'location-differences.tsv').open('w') as handle:
        handle.write('windows\tcompiled_position\tnode_position\texample_address\tbuilds\n')
        for (mine, theirs), rows in sorted(other.items(), key=lambda x: (-len(x[1]), x[0])):
            mine = re.sub(r'^/Users/[^/]+/\.cargo/registry/src/[^/]+/|^/Users/.*?/work/wt-[^/]+/', '', mine)
            handle.write(f"{len(rows)}\t{mine}\t{theirs}\t{min(r[1] for r in rows):#x}\t{' '.join(sorted({r[8] for r in rows}))}\n")
    out['windows_with_other_names_or_data'] = len(names)
    out['windows_with_other_source_positions_only'] = len(leads) - len(names)
    out['contradicting_windows'] = len(leads)
    (HERE / 'results.json').write_text(json.dumps(out, indent=1, sort_keys=True) + '\n')
    return out


if __name__ == '__main__':
    r = main()
    for s, v in r['sections'].items():
        print(s, v['bytes'], 'equal', v['equal'], 'callee', v['callee'], 'open', v['open'])
        for k, c in v['kinds'].items():
            print(f"  {k:40} {c['objects']:6} {c['bytes']:8} equal {c['equal']:8} callee {c['callee']:7}")
    print(json.dumps(r['boundary_check'], indent=1, sort_keys=True))
    print(r['functions_with_data_paired'], r['jump_tables'], 'contradicting windows', r['contradicting_windows'])
    for k, v in r['owners'].items():
        print(f"{k:32} exclusive {v.get('exclusive_bytes', 0):8} equal {v.get('exclusive_equal', 0):8}  shared {v.get('shared_bytes', 0):8}")
