#!/usr/bin/env python3
"""Select equal, unregistered data objects from the captures of rerun.py and write them as data windows.

An object is kept when
  1. its compiled bytes, placed as described in rerun.py, equal the node's bytes;
  2. its pointer slots are exactly the node's R_X86_64_RELATIVE slots of that range, and each slot that leads to
     file-backed data leads into an object that is itself equal here, in the earlier run or in the registry;
  3. registered code reaches it: a window equal outside its relocation fields refers to it, or a pointer slot of an
     equal or registered object does;
  4. no byte of it is in a registered window. Of nested objects the largest is kept.

  register.py            select and write records.json, data.bin, results.json, results.tsv
  register.py --shards   also write the data-window shards and pin the evidence
"""
import bisect
import collections
import hashlib
import json
import lzma
from pathlib import Path
import pickle
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / 'RE-002-node115-data-objects'
sys.path.insert(0, str(OLD))
import partition      # noqa: E402
import report         # noqa: E402
import scan           # noqa: E402
import byte_progress  # noqa: E402  (tools/, added by scan)

ROOT, NAME = scan.ROOT, HERE.name
SECTIONS = ('.rodata', '.data.rel.ro', '.data')
PREFIX, TAIL = 'node115-dobj2-', '-data-objects-rerun.json'
KIND = 'rustc 1.95.0 object of a committed harness; jump-table cells placed at the paired function, pointer slots zero as in the file'
KIND_C = 'C object of tikv-jemalloc-sys built by a committed harness (cc, GCC 13.3.0); pointer slots zero as in the file'
BASIS = 'Complete compiled section or merge entry, at the address the node operand or pointer slot gives'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Cover:
    """Disjoint sorted intervals."""

    def __init__(self, rows=()):
        self.rows = []
        for a, b in sorted(rows):
            if self.rows and a <= self.rows[-1][1]:
                self.rows[-1][1] = max(b, self.rows[-1][1])
            else:
                self.rows.append([a, b])
        self.starts = [r[0] for r in self.rows]

    def touches(self, a, b):
        i = bisect.bisect_right(self.starts, a) - 1
        return (i >= 0 and self.rows[i][1] > a) or (i + 1 < len(self.rows) and self.rows[i + 1][0] < b)

    def count(self, a, b):
        i, total = max(0, bisect.bisect_right(self.starts, a) - 1), 0
        while i < len(self.rows) and self.rows[i][0] < b:
            total += max(0, min(b, self.rows[i][1]) - max(a, self.rows[i][0]))
            i += 1
        return total


class Windows:
    """Registered code windows; `equal` says whether one is equal outside its relocation fields."""

    def __init__(self, node):
        self.node, self.cache, self.records = node, {}, {}
        rows = byte_progress.load_registry(ROOT)['windows']
        self.by = {w['start']: w for w in rows if w['target'] == 'node115'
                   and w.get('comparison_mode', 'offset-aligned') == 'offset-aligned'}

    def equal(self, start):
        if start not in self.cache:
            self.cache[start] = start in self.by and self.check(self.by[start])
        return self.cache[start]

    def check(self, w):
        src = w['source']
        body = (ROOT / src['path']).read_bytes()
        if src['encoding'] == 'hex':
            body = bytes.fromhex(body.decode())
        size, at = w['end'] - w['start'], src.get('offset', 0)
        body, ref, rel = body[at:at + size], w.get('relocations'), []
        if ref:
            if ref['path'] not in self.records:
                self.records[ref['path']] = json.loads((ROOT / ref['path']).read_text(encoding="utf-8"))
            rel = self.records[ref['path']]
            for key in ref['pointer']:
                rel = rel[key]
            rel = [rel] if isinstance(rel, dict) else rel
        if sha(body) != src['body_sha256']:
            return False
        try:
            return byte_progress.compare(body, self.node.read(w['start'], size), rel)['relocation_qualified']
        except (ValueError, KeyError):
            return False


def origin(node, rel, va, size):
    """Library that a panic Location names, from its file name in the node."""
    row = rel.get(va)
    if size != 24 or not row or row[1]:
        return None
    try:
        text = node.read(row[2], struct.unpack('<Q', node.read(va + 8, 8))[0] & 0xffff)
    except ValueError:
        return None
    if not text.endswith(b'.rs'):
        return None
    if b'/z_vendor/' in text or b'/z_forks/' in text:
        return 'vendored-crates'
    m = re.search(rb'library/(core|alloc|std)/src/', text)
    return 'rust-' + m[1].decode() if m else None


def main():
    node = scan.Node()
    rel, windows = node.relocations(), Windows(node)
    part = partition.Partition(node, scan.load()).run()
    graph = report.Graph(part, windows.by)
    spans = {s: part.spans[s] for s in SECTIONS}
    data_rows = [w for w in byte_progress.load_registry(ROOT, 'research/data-windows.json')['data_windows']
                 + byte_progress.load_registry(ROOT).get('data_windows', []) if not w['id'].startswith(PREFIX)]
    taken = Cover((w['address'], w['address'] + w['size']) for w in data_rows)
    old = [(int(a, 16), int(b)) for a, b, *_ in (x.split('\t') for x in lzma.open(OLD / 'equal-ranges.tsv.xz', 'rt'))]
    builds = [line.split()[1] for line in (HERE / 'builds.txt').read_text(encoding="utf-8").splitlines()]
    rank = {re.sub(r'^RE-\d+-', '', '-'.join(Path(b).parts[2:-1]) if '/' in b else b): i for i, b in enumerate(builds)}
    content, summary = {}, []
    for path in sorted((ROOT / 'work/dobj/captures').glob('*.pickle'), key=lambda p: rank.get(p.stem, 1e9)):
        if path.stem not in rank:
            continue
        data = pickle.loads(path.read_bytes())
        for key, row in data['content'].items():
            if any(a <= key[0] and key[0] + key[1] <= b for a, b in spans.values()):
                content.setdefault(key, (*row, data['tag'], data['ranges'][key][2]))
        summary.append((data['tag'], len(data['functions']), data['content'].keys()))
    # rules 1 and 2
    slots, reasons = sorted(rel), collections.Counter()
    good = {}
    for (va, size), row in content.items():
        inside = slots[bisect.bisect_left(slots, va):bisect.bisect_left(slots, va + size)]
        if node.read(va, size) != row[1]:
            reasons['bytes differ'] += 1
        elif [s - va for s in inside] != sorted(o for o, _ in row[2]) or any(rel[s][0] != 8 or rel[s][1] for s in inside):
            reasons['pointer slots differ'] += 1
        else:
            good[va, size] = row
    bss = node.by['.bss']
    while True:
        equal = Cover([(a, a + n) for a, n in good] + [(a, a + n) for a, n in old] + [tuple(r) for r in taken.rows])
        drop = [k for k, row in good.items() if any(
            any(a <= t < b for a, b in spans.values()) and not equal.touches(t, t + 1) for _, t in row[2])]
        if not drop:
            break
        reasons['a pointer leads to data that is not equal'] += len(drop)
        for k in drop:
            del good[k]
    # rule 3
    functions = part.cache['funcs']
    refs = collections.defaultdict(list)
    got = node.by['.got']
    for fn, insn, target, _, _ in zip(*[iter(part.cache['refs'])] * 5):
        slot = None
        if got['address'] <= target < got['address'] + got['size'] and rel.get(target) and not rel[target][1]:
            slot, target = target, rel[target][2]
        refs[target].append((functions[fn][0], insn, slot))
    addresses = sorted(refs)
    pointers = collections.defaultdict(list)
    for slot, (typ, name, value) in rel.items():
        if not name:
            pointers[value].append(slot)
    values = sorted(pointers)

    def direct(va, size):
        for target in addresses[bisect.bisect_left(addresses, va):bisect.bisect_left(addresses, va + size)]:
            for fn, insn, slot in refs[target]:
                if windows.equal(fn):
                    yield fn, insn, slot

    def through(va, size):
        for value in values[bisect.bisect_left(values, va):bisect.bisect_left(values, va + size)]:
            yield from pointers[value]

    reach = {}
    for key in good:
        found = min(direct(*key), default=None)
        if found:
            reach[key] = {'function': found[0], 'instruction': found[1], **({'got': found[2]} if found[2] else {})}
    starts = sorted(good)
    known = dict(reach)
    owners = {(w['address'], w['size']): w for w in data_rows}
    registered = sorted(owners)
    while True:
        new = {}
        for key in good:
            if key in known:
                continue
            for slot in through(*key):
                i = bisect.bisect_right(registered, (slot, 1 << 62)) - 1
                if i >= 0 and registered[i][0] <= slot < sum(registered[i]):
                    w = owners[registered[i]]
                    new[key] = {'slot': slot, 'owner': (w['component'], w.get('dependency')), 'function': None}
                    break
                j = bisect.bisect_right(starts, (slot, 1 << 62)) - 1
                parent = next((starts[k] for k in range(j, max(-1, j - 4), -1)
                               if starts[k][0] <= slot < sum(starts[k]) and starts[k] in known), None)
                if parent:
                    new[key] = {'slot': slot, 'function': known[parent]['function'], 'owner': known[parent].get('owner')}
                    break
        if not new:
            break
        known.update(new)
    reasons['no registered code reaches it'] += len(good) - len(known)
    # rule 4
    chosen, busy, nested = [], [], 0
    for key in sorted(known, key=lambda k: (-k[1], k[0])):
        if taken.touches(key[0], sum(key)):
            reasons['already registered, whole or in part'] += 1
            continue
        i = bisect.bisect_right(busy, (key[0], 1 << 62)) - 1
        if (i >= 0 and sum(busy[i]) > key[0]) or (i + 1 < len(busy) and busy[i + 1][0] < sum(key)):
            nested += 1
            continue
        if 8 * len(good[key][2]) >= key[1]:
            reasons['only pointer slots'] += 1
            continue
        bisect.insort(busy, key)
        chosen.append(key)
    reasons['inside a larger kept object'] = nested
    chosen.sort()
    # records
    kinds = {o[0]: o[2] for o in part.objects}
    objects_at = [o[0] for o in part.objects]
    blob, records = bytearray(), []
    for va, size in chosen:
        name, body, links, tag, cells = good[va, size]
        how, section = known[va, size], node.section(va)
        w = windows.by.get(how['function']) if how['function'] else None
        component, dependency = (w['component'], w.get('dependency')) if w else how['owner']
        dependency = origin(node, rel, va, size) or dependency
        kind = kinds[objects_at[bisect.bisect_right(objects_at, va) - 1]]
        records.append({
            'address': va, 'size': size, 'section': section, 'kind': kind, 'input_section': re.sub(r'\.?[0-9a-f]{32}(\.\d+)?$', '', name)[:80],
            'build': tag, 'offset': len(blob), 'sha256': sha(body), 'component': component, 'dependency': dependency,
            'reached_by': {k: v for k, v in how.items() if k != 'owner' and v is not None},
            **({'cells': cells} if cells else {}),
            'relocations': [{'offset': o, 'width': 8, 'kind': 8, 'addend': t} for o, t in sorted(links)]})
        blob += body
    (HERE / 'data.bin').write_bytes(bytes(blob))
    doc = {'target_sha256': scan.SHA256, 'data_sha256': sha(blob), 'rejected': dict(reasons), 'records': records}
    (HERE / 'records.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
    # result tables: equal bytes per kind before, with the alloc builds, and with all builds
    alloc = [k for tag, _, keys in summary if 'alloc' in tag or 'ring-rows' in tag or 'btree-search' in tag for k in keys]
    groups = {'before': Cover((a, a + n) for a, n in old),
              'with the rust-alloc builds': Cover([(a, a + n) for a, n in old] + [(a, a + n) for a, n in alloc]),
              'with all builds of this packet': Cover([(a, a + n) for a, n in old] + [(a, a + n) for a, n in content])}
    window_cover = Cover([tuple(r) for r in taken.rows] + [(a, a + n) for a, n in chosen])
    table = collections.defaultdict(lambda: collections.Counter())
    by_owner = collections.defaultdict(lambda: collections.Counter())
    for i, (a, b, kind) in enumerate(part.objects):
        row = table[f'{node.section(a)} {kind}']
        values_ = {'bytes': b - a, **{g: c.count(a, b) for g, c in groups.items()},
                   'registered before': taken.count(a, b), 'registered after': window_cover.count(a, b)}
        row.update(values_)
        names = {graph.labels[f] for f in graph.users[i]}
        if len(names) == 1:
            by_owner[names.pop()].update(values_)
    # the question of the issue: data that registered rust-alloc windows refer to (list of RE-002-node115-alloc-call-closure)
    asked = collections.Counter()
    for line in (HERE.parent / 'RE-002-node115-alloc-call-closure/data-projection.tsv').read_text(encoding="utf-8").splitlines()[2:]:
        a, n = line.split('\t')[:2]
        a, n = int(a, 16), int(n)
        asked.update({'objects': 1, 'bytes': n, **{g: c.count(a, a + n) for g, c in groups.items()},
                      'registered before': taken.count(a, a + n), 'registered after': window_cover.count(a, a + n)})
    results = {'target_sha256': scan.SHA256, 'records': len(records), 'bytes': len(blob), 'pointer_slots': sum(len(r['relocations']) for r in records),
               'rejected': dict(reasons), 'kinds': {k: dict(v) for k, v in sorted(table.items(), key=lambda x: -x[1]['bytes'])},
               'rust_alloc_references': dict(asked),
               'exclusive_owners': {k: dict(v) for k, v in sorted(by_owner.items(), key=lambda x: -x[1]['bytes'])},
               'builds': [{'tag': t, 'node_functions': n, 'equal_ranges': len(k), 'equal_bytes': sum(x[1] for x in k),
                           'registered_objects': sum(r['build'] == t for r in records)} for t, n, k in summary]}
    (HERE / 'results.json').write_text(json.dumps(results, indent=1) + '\n', encoding="utf-8")
    total = collections.Counter()
    for v in table.values():
        total.update(v)
    print(len(records), 'objects', len(blob), 'bytes', dict(total))
    print(dict(reasons))
    if '--shards' in sys.argv:
        shards(records, bytes(blob))


def shards(records, blob):
    """One shard per owner; the index gets the shard names and the two evidence pins."""
    folder = ROOT / 'research/data-windows'
    for path in folder.glob('*' + TAIL):
        path.unlink()
    groups, rel = collections.defaultdict(list), HERE.relative_to(ROOT).as_posix()
    for i, r in enumerate(records):
        how = r['reached_by']
        where = f"read by {how['function']:#x}" if how.get('function') else f"named by slot {how['slot']:#x}"
        w = {'id': f"{PREFIX}{r['address']:x}", 'target': 'node115', 'component': r['component'],
             'label': f"{r['kind']}, {r['size']} bytes, {where}", 'section': r['section'], 'address': r['address'], 'size': r['size'],
             'target_body_sha256': r['sha256'],
             'source': {'path': f'{rel}/data.bin', 'encoding': 'binary', 'offset': r['offset'], 'length': r['size'], 'body_sha256': r['sha256']},
             'source_kind': KIND_C if r['dependency'] == 'native-libraries' else KIND, 'boundary_basis': BASIS, 'evidence': f'{rel}/records.json',
             'relocations': {'path': f'{rel}/records.json', 'pointer': ['records', i, 'relocations']} if r['relocations'] else None}
        if r['dependency']:
            w['dependency'] = r['dependency']
        groups[f"dep-{r['dependency']}-{r['component']}" if r['dependency'] else f"fp-{r['component']}"].append(w)
    path = ROOT / 'research/data-windows.json'
    index = json.loads(path.read_text(encoding="utf-8"))
    index['shards'] = [s for s in index['shards'] if not s.endswith(TAIL)]
    for owner in sorted(groups):
        name = f'research/data-windows/{owner}{TAIL}'
        (ROOT / name).write_text(json.dumps({'schema_version': 1, 'windows': [], 'data_windows': groups[owner]},
                                            separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
        index['shards'].append(name)
    for name in ('data.bin', 'records.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = sha((HERE / name).read_bytes())
    path.write_text(json.dumps(index, indent=2, ensure_ascii=False) + '\n', encoding="utf-8")
    print(len(groups), 'shards')


if __name__ == '__main__':
    main()
