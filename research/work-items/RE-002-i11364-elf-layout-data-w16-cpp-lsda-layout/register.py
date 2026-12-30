#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w16: C++ exception tables from the section order of rebuilt GCC objects.

MIT. Input: the RocksDB/Snappy C++ objects that build.sh compiles (GCC 13.3.0 through librocksdb-sys
0.11.0+8.1.1's cc build). Every `.gcc_except_table*` section of an object is one exception table of one
function. lld keeps such a section even when --gc-sections drops its function (an FDE keeps its LSDA
alive, and a section outside a COMDAT group is not dropped with the function), and it places the
sections of one object in section-header order, each at its own alignment. That is why the node's C++
region holds tables that no FDE names. This packet lays out each object's tables in that order:

  anchor       a section outside any COMDAT group, without relocations and of at least 16 bytes, whose
               bytes occur exactly once in the node's .gcc_except_table and in no other object. This is the only use of node
               bytes as a locator. It fixes the object's place.
  first wins   a section in a COMDAT group is dropped when an object placed earlier (by anchor address)
               has the same group signature; otherwise it is kept.
  chaining     the first table of an object starts at the end of the previous anchored object when that
               object was laid out completely and the walk from there reaches this object's anchor at
               its anchor address; otherwise the walk starts at the anchor.
  backward     from the anchor, earlier sections are placed end to end only while the following kept
               section has alignment 1 (with alignment 4 the padding before it is not determined).
  forward      each kept section starts at the cursor rounded up to its alignment; the padding is zeros.

Every placed table and padding byte must equal the node; the walk stops at the first difference.
Relocated fields (type entries) stay open. Bytes that other shards hold are left out.

  register.py --objects DIR              import: records.tsv, lsda.bin, summary.json, shard and pins
  register.py --check [--objects DIR]    verify committed records/windows against the node (and the
                                         model against the objects again when DIR is given)
  register.py --self-test                corruption controls on the committed layout
"""
import argparse
import bisect
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-layout-data-w16-gcc-except-table.json'
SECTION = '.gcc_except_table'
RECORDS, BLOB, SUMMARY = 'records.tsv', 'lsda.bin', 'summary.json'
HEADER = 'address\tbytes\tkind\talign\tobject\tsection\tgroup\tsection_sha256\trelocated'
OWNER = ('foundation', 'native-libraries')
ANCHOR_MIN = 16
SHF_GROUP = 0x200


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, msg):
    if not ok:
        raise SystemExit(f'error: {msg}')


class Node:
    def __init__(self):
        self.data = TARGET.read_bytes()
        require(sha(self.data) == TARGET_SHA, 'node #115 digest')
        shoff, = struct.unpack_from('<Q', self.data, 0x28)
        shnum, shstrndx = struct.unpack_from('<HH', self.data, 0x3c)
        secs = [struct.unpack_from('<IIQQQQ', self.data, shoff + 64 * i) for i in range(shnum)]
        so = secs[shstrndx][4]
        self.secs = {}
        for n, _t, _f, a, o, sz in secs:
            self.secs[self.data[so + n:self.data.index(b'\0', so + n)].decode()] = (a, o, sz)
        self.va, off, size = self.secs[SECTION]
        self.table = self.data[off:off + size]

    def at(self, va, n):
        i = va - self.va
        require(0 <= i and i + n <= len(self.table), f'{va:#x}+{n} outside {SECTION}')
        return self.table[i:i + n]


class Sec:
    __slots__ = ('index', 'name', 'align', 'data', 'fields', 'group')

    def __init__(self, index, name, align, data, fields, group):
        self.index, self.name, self.align, self.data, self.fields, self.group = index, name, align, data, fields, group


def read_object(blob):
    """(LSDA sections in section-header order, every COMDAT group signature of the object)."""
    o = uc.Object(blob)
    members, groups = {}, set()
    for s in o.sh:
        if s[1] != 17:  # SHT_GROUP
            continue
        symtab = o.sh[s[6]]
        name, = struct.unpack_from('<I', blob, symtab[4] + 24 * s[7])
        strtab = o.sh[symtab[6]][4]
        sig = blob[strtab + name:blob.index(b'\0', strtab + name)].decode()
        groups.add(sig)
        for m in struct.unpack_from(f'<{s[5] // 4}I', blob, s[4])[1:]:
            members[m] = sig
    secs = []
    for i, s in enumerate(o.sh):
        name = o.section_name(i)
        if not name.startswith(SECTION) or s[1] != 1 or not s[5]:
            continue
        group = members.get(i)
        require((group is not None) == bool(s[2] & SHF_GROUP), f'{name}: group flag and group section disagree')
        fields = set()
        if i in o.rela:
            for off in o.relocations(i):
                fields.update(range(off, off + 4))
        secs.append(Sec(i, name, max(s[8], 1), o.section(i), frozenset(fields), group))
    return secs, groups


def load_objects(folder):
    out = []
    for path in sorted(Path(folder).glob('*.o')):
        blob = path.read_bytes()
        if blob[:4] != b'\x7fELF' or struct.unpack_from('<HH', blob, 16) != (1, 62):
            continue
        secs, groups = read_object(blob)
        if secs:
            out.append((path.name, secs, groups))
    require(out, f'no objects with {SECTION} sections in {folder}')
    return out


def equal(node, va, sec):
    if va < node.va or va + len(sec.data) > node.va + len(node.table):
        return False
    got = node.at(va, len(sec.data))
    return all(got[j] == sec.data[j] for j in range(len(sec.data)) if j not in sec.fields)


def zeros(node, a, b):
    return a >= node.va and all(v == 0 for v in node.at(a, b - a)) if b > a else True


def anchor(node, secs, shared):
    best = None
    for k, s in enumerate(secs):
        if s.group is None and not s.fields and len(s.data) >= ANCHOR_MIN and s.data not in shared:
            first = node.table.find(s.data)
            if first >= 0 and node.table.find(s.data, first + 1) < 0:
                if best is None or len(s.data) > len(secs[best[0]].data):
                    best = (k, node.va + first)
    return best


def forward(node, secs, start, cur, out):
    """Place secs[start:] from cur. Returns (end, complete)."""
    for s in secs[start:]:
        va = -(-cur // s.align) * s.align
        if not zeros(node, cur, va) or not equal(node, va, s):
            return cur, False
        if va > cur:
            out.append((cur, va - cur, 'pad', None))
        out.append((va, len(s.data), 'table', s))
        cur = va + len(s.data)
    return cur, True


def layout(node, objects, stats=None):
    """Placements [(va, size, kind, object, Sec or None)] in object order."""
    stats = Counter() if stats is None else stats
    anchored = []
    seen_in = Counter(d for _, secs, _ in objects for d in {s.data for s in secs})
    shared = {d for d, n in seen_in.items() if n > 1}  # a table that two objects have does not place either
    for name, secs, groups in objects:
        a = anchor(node, secs, shared)
        if a is None:
            stats['objects without an anchor'] += 1
            continue
        anchored.append((a[1], name, secs, groups, secs[a[0]]))
    anchored.sort(key=lambda r: r[0])
    seen, prev_end, out = set(), None, []
    for at, name, secs, groups, anc in anchored:
        kept = [s for s in secs if s.group is None or s.group not in seen]
        stats['tables dropped by first wins'] += len(secs) - len(kept)
        k = kept.index(anc)
        rows, complete = None, False
        if prev_end is not None:
            trial = []
            end, done = forward(node, kept, 0, prev_end, trial)
            if any(s is anc and va == at for va, _, _, s in trial):
                rows, complete = trial, done
                stats['objects chained to the previous one'] += 1
        if rows is None:
            back, cur = [], at
            for j in range(k - 1, -1, -1):
                if kept[j + 1].align != 1:
                    stats['backward walks stopped by alignment'] += 1
                    break
                va = cur - len(kept[j].data)
                if va % kept[j].align or not equal(node, va, kept[j]):
                    stats['backward walks stopped by a difference'] += 1
                    break
                back.append((va, len(kept[j].data), 'table', kept[j]))
                cur = va
            rows = back[::-1]
            end, complete = forward(node, kept, k, at, rows)
            stats['objects placed from their anchor'] += 1
        stats['objects laid out completely' if complete and len([r for r in rows if r[2] == 'table']) == len(kept)
              else 'objects laid out in part'] += 1
        out += [(va, n, kind, name, s) for va, n, kind, s in rows]
        prev_end = end if complete else None
        seen |= groups
    return out


def registered(skip):
    index = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    rows = list(index.get('data_windows', []))
    for shard in index.get('shards', []):
        if shard != skip:
            rows += json.loads((ROOT / shard).read_text(encoding="utf-8")).get('data_windows', [])
    spans = sorted((w['address'], w['address'] + w['size']) for w in rows
                   if w.get('target') == 'node115' and w.get('section') == SECTION)
    merged = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return merged


def is_taken(spans, x):
    i = bisect.bisect_right(spans, [x, 1 << 62]) - 1
    return i >= 0 and spans[i][0] <= x < spans[i][1]


def pieces(node, placed, taken):
    """Registered runs: placed bytes outside relocated fields and other shards, merged when adjacent."""
    keep = set()
    for va, n, kind, _name, s in placed:
        for j in range(n):
            if (kind == 'pad' or j not in s.fields) and not is_taken(taken, va + j):
                keep.add(va + j)
    runs, start = [], None
    for x in sorted(keep):
        if start is None or x != prev + 1:
            if start is not None:
                runs.append((start, prev + 1))
            start = x
        prev = x
    if start is not None:
        runs.append((start, prev + 1))
    return [(a, node.at(a, b - a)) for a, b in runs]


def records_text(placed):
    """Every placement of the layout (also tables that other shards hold), in object order."""
    lines = [HEADER]
    for va, n, kind, name, s in placed:
        lines.append('\t'.join([f'{va:x}', str(n), kind, '1' if s is None else str(s.align), name,
                                '' if s is None else s.name, '' if s is None or s.group is None else s.group,
                                sha(bytes(n)) if s is None else sha(s.data),
                                '' if s is None else ','.join(str(f) for f in sorted(s.fields))]))
    return '\n'.join(lines) + '\n'


def windows(runs):
    blob, out = bytearray(), []
    for a, data in runs:
        out.append({
            'id': f'node115-elf-layout-w16-lsda-{a:x}', 'target': 'node115', 'component': OWNER[0],
            'dependency': OWNER[1], 'section': SECTION, 'address': a, 'size': len(data),
            'target_body_sha256': sha(data),
            'source_kind': 'C++ exception tables laid out from rebuilt GCC 13.3.0 objects (section order, COMDAT first wins)',
            'label': f'{len(data)} B of C++ exception tables and padding',
            'boundary_basis': 'Adjacent placed table and padding bytes outside other shards and relocated fields',
            'evidence': f'{PACKET}/{RECORDS}', 'relocations': None,
            'source': {'path': f'{PACKET}/{BLOB}', 'encoding': 'binary', 'offset': len(blob), 'length': len(data),
                       'body_sha256': sha(data)}})
        blob += data
    return out, bytes(blob)


def dump(obj):
    return (json.dumps(obj, indent=1) + '\n').encode()


def do_import(folder):
    node = Node()
    objects = load_objects(folder)
    stats = Counter()
    placed = layout(node, objects, stats)
    runs = pieces(node, placed, registered(SHARD))
    wins, blob = windows(runs)
    text = records_text(placed)
    (HERE / RECORDS).write_text(text, encoding="utf-8")
    (HERE / BLOB).write_bytes(blob)
    (ROOT / SHARD).write_bytes(dump({'schema_version': 1, 'windows': [], 'data_windows': wins}))
    tables = [p for p in placed if p[2] == 'table']
    summary = {
        'target_sha256': TARGET_SHA,
        'objects': len(objects), 'placed_tables': len(tables), 'placed_table_bytes': sum(p[1] for p in tables),
        'placed_pad_bytes': sum(p[1] for p in placed if p[2] == 'pad'),
        'records': len(text.splitlines()) - 1, 'windows': len(wins), 'bytes': len(blob),
        'objects_sha256': sha(''.join(f'{n}\t{sha(b"".join(s.data for s in secs))}\n'
                                      for n, secs, _ in objects).encode()),
        'stats': dict(sorted(stats.items())),
    }
    (HERE / SUMMARY).write_bytes(dump(summary))
    path = ROOT / 'research/data-windows.json'
    index = json.loads(path.read_text(encoding="utf-8"))
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    index['evidence_sha256'].update({f'{PACKET}/{n}': sha((HERE / n).read_bytes()) for n in (RECORDS, BLOB)})
    path.write_text(json.dumps(index, indent=2, ensure_ascii=False) + '\n', encoding="utf-8")
    for p in (SHARD, f'{PACKET}/{RECORDS}', f'{PACKET}/{BLOB}', f'{PACKET}/{SUMMARY}'):
        print(sha((ROOT / p).read_bytes()), p)
    print(json.dumps({k: v for k, v in summary.items()}, indent=1))


def committed():
    rows = []
    for line in (HERE / RECORDS).read_text(encoding="utf-8").splitlines()[1:]:
        va, n, kind, align, obj, name, group, digest, fields = line.split('\t')
        rows.append(dict(va=int(va, 16), n=int(n), kind=kind, align=int(align), obj=obj, name=name, group=group or None,
                         sha=digest, fields=frozenset(int(f) for f in fields.split(',') if f)))
    return rows


def verify(node, rows, wins, blob, taken):
    """Every window inside a record and equal to the node and the blob; every record equal to the node outside
    its relocated fields (sections without relocations: section sha = node sha); no overlap with other shards."""
    require(rows, 'no records')
    spans = []
    for r in rows:
        got = node.at(r['va'], r['n'])
        if r['kind'] == 'pad':
            require(got == bytes(r['n']) and r['sha'] == sha(bytes(r['n'])), f"pad {r['va']:#x} not zeros")
        elif not r['fields']:
            require(sha(got) == r['sha'], f"table {r['va']:#x} differs from the node")
        spans.append((r['va'], r['va'] + r['n'], r['fields']))
    spans.sort(key=lambda t: t[0])
    for (a, b, _), (c, _, _) in zip(spans, spans[1:]):
        require(b <= c, f'records overlap at {c:#x}')
    starts = [a for a, _, _ in spans]
    cursor = 0
    for w in wins:
        a, n = w['address'], w['size']
        data = blob[w['source']['offset']:w['source']['offset'] + w['source']['length']]
        require(w['source']['offset'] == cursor and len(data) == n, f"{w['id']}: blob offset")
        cursor += n
        require(sha(data) == w['target_body_sha256'] == w['source']['body_sha256'], f"{w['id']}: digest")
        require(data == node.at(a, n), f"{w['id']}: differs from the node")
        for x in range(a, a + n):
            i = bisect.bisect_right(starts, x) - 1
            require(i >= 0 and spans[i][0] <= x < spans[i][1] and x - spans[i][0] not in spans[i][2],
                    f"{w['id']}: byte {x:#x} outside a placed record or in a relocated field")
            require(not is_taken(taken, x), f"{w['id']}: byte {x:#x} held by another shard")
    require(cursor == len(blob), 'lsda.bin has bytes no window names')


def do_check(folder):
    node = Node()
    rows = committed()
    wins = json.loads((ROOT / SHARD).read_text(encoding="utf-8"))['data_windows']
    blob = (HERE / BLOB).read_bytes()
    verify(node, rows, wins, blob, registered(SHARD))
    index = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    require(SHARD in index['shards'], f'{SHARD} not in research/data-windows.json')
    for n in (RECORDS, BLOB):
        require(index['evidence_sha256'].get(f'{PACKET}/{n}') == sha((HERE / n).read_bytes()), f'{n} pin')
    if folder:
        placed = layout(node, load_objects(folder))
        runs = pieces(node, placed, registered(SHARD))
        require(records_text(placed) == (HERE / RECORDS).read_text(encoding="utf-8"), 'records differ from the objects')
        require(windows(runs)[1] == blob, 'lsda.bin differs from the objects')
        print('objects: layout rebuilt, records and lsda.bin equal')
    print(f'check: {len(rows)} records, {len(wins)} windows, {len(blob)} B equal to the node')


def fake_objects(node, rows):
    """Objects rebuilt from committed table records (relocation-free ones carry their node bytes, the rest get
    their compiled bytes back only outside fields, which equal() ignores)."""
    by = {}
    for r in rows:
        if r['kind'] == 'table':
            by.setdefault(r['obj'], []).append(r)
    out = []
    for name, rs in by.items():
        secs = [Sec(i, r['name'], r['align'], node.at(r['va'], r['n']), r['fields'], r['group'])
                for i, r in enumerate(rs)]
        out.append((name, secs, {s.group for s in secs if s.group}))
    return out


def do_self_test():
    node = Node()
    rows = committed()
    wins = json.loads((ROOT / SHARD).read_text(encoding="utf-8"))['data_windows']
    blob = (HERE / BLOB).read_bytes()
    taken = registered(SHARD)
    verify(node, rows, wins, blob, taken)
    print('control ok: committed records and windows accepted')
    failures = 0

    def expect_fail(label, fn):
        nonlocal failures
        try:
            fn()
        except SystemExit:
            print(f'control rejected: {label}')
            return
        failures += 1
        print(f'CONTROL NOT REJECTED: {label}')

    bad = bytearray(blob)
    bad[len(bad) // 2] ^= 1
    expect_fail('flipped byte in lsda.bin', lambda: verify(node, rows, wins, bytes(bad), taken))
    moved = [dict(w) for w in wins]
    moved[0] = dict(moved[0], address=moved[0]['address'] + 1)
    expect_fail('window moved by one byte', lambda: verify(node, rows, moved, blob, taken))
    table = next(i for i, r in enumerate(rows) if r['kind'] == 'table' and not r['fields'])
    wrong = [dict(r) for r in rows]
    wrong[table]['sha'] = sha(b'x')
    expect_fail('table record digest altered', lambda: verify(node, wrong, wins, blob, taken))
    pad = [i for i, r in enumerate(rows) if r['kind'] == 'pad']
    if pad:
        shifted = [dict(r) for r in rows]
        shifted[pad[0]]['va'] -= 1
        expect_fail('padding record over a table byte', lambda: verify(node, shifted, wins, blob, taken))
    w = wins[0]
    expect_fail('window held by another shard', lambda: verify(node, rows, wins, blob,
                                                               sorted([[w['address'], w['address'] + 1]] + taken)))
    # Model controls: objects made from the committed table records (their node bytes, relocated fields
    # ignored by equal()) are laid out again; the placements must come back, and a corrupted table must not.
    objs = fake_objects(node, rows)
    want = [(r['va'], r['n'], r['kind'], r['obj']) for r in rows]
    again = [(va, n, kind, name) for va, n, kind, name, _ in layout(node, objs)]
    require(sorted(again) == sorted(want), f'model control: layout from records differs ({len(again)} vs {len(want)})')
    print('control ok: the layout of the records comes back')
    name, secs, groups = max(objs, key=lambda o: len(o[1]))
    victim = max((s for s in secs if not s.fields and s is not secs[0]), key=lambda s: len(s.data))
    for label, data in (('flipped table byte in an object', bytes([victim.data[0] ^ 0xff]) + victim.data[1:]),
                        ('table one byte shorter', victim.data[:-1])):
        fixed = [Sec(s.index, s.name, s.align, data, s.fields, s.group) if s is victim else s for s in secs]
        got = layout(node, [(n, fixed, g) if n == name else (n, x, g) for n, x, g in objs])
        # rejected: the corrupted table is not placed, or the tables after it no longer line up
        if sorted((va, n, kind, o) for va, n, kind, o, _ in got) == sorted(want):
            failures += 1
            print(f'CONTROL NOT REJECTED: {label}')
        else:
            print(f'control rejected: {label}')
    require(failures == 0, f'{failures} corruption controls were accepted')
    print('self-test: all controls rejected, uncorrupted control accepted')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--objects')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args()
    if a.self_test:
        do_self_test()
    elif a.check:
        do_check(a.objects)
    else:
        require(a.objects, '--objects DIR is required for an import')
        do_import(a.objects)


if __name__ == '__main__':
    main()
