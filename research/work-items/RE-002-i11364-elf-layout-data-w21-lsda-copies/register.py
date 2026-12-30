#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w21: other copies of compiled Rust exception tables.

MIT. A Rust function that several codegen units instantiate can leave one exception table
(`.gcc_except_table.<fn>`) per copy in node #115. lld drops the code of a dead copy with
--gc-sections but keeps its non-COMDAT table, so many copies are orphans that no FDE names.
Other packets registered one copy each, from compiled objects. This packet registers the other
copies, with the compiled bytes of the registered copy as the source.

A copy is accepted only if all of these hold:
  - origin: a registered node115 `.gcc_except_table` window of a compiled Rust packet (ORIGIN_PACKETS)
    whose committed source bytes equal its node bytes; the origin table starts at an address that a
    node FDE names as its LSDA, it lies fully in that window, and its type-table entries are all zero
    (a non-zero entry is pc-relative, so its bytes depend on the place);
  - the copy starts on a 4-byte boundary in bytes that no data window holds, outside the C++
    region, and is reached by reading tables in order from the start of its open island (each
    table's extent from its header, call-site table, action records, type table and exception-spec
    lists, then the `.p2align 2, 0x0` fill that rustc puts at the end of every table section);
  - its bytes equal the origin table, and its fill bytes are zero and inside the island.
The first origin (by origin packet order, then address) wins. Nothing is copied from the node:
the node is read to find open islands, to parse table extents and FDE LSDA pointers, and to compare.

  register.py              import -> tables.bin, records.tsv, summary.json, shard and pins
  register.py --check      verify every committed window against the node and its origin again
  register.py --self-test  corruption controls
"""
import bisect
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-layout-data-w21-lsda-copies.json'
INDEX = ROOT / 'research/data-windows.json'
SEC = '.gcc_except_table'
CPP = (0x405c1c, 0x4303e4)  # C++ (GCC) table region, RE-002-i11364-elf-layout-data-w16-cpp-lsda-layout
ORIGIN_PACKETS = (  # packets whose .gcc_except_table sources are rustc 1.95.0 compiled tables
    'RE-002-i11364-elf-layout-data-w1-lsda',
    'RE-003-node115-elf-data-core-dec24-w1',
    'RE-002-i11364-elf-layout-data-w3-unwind-rebuilds',
    'RE-002-i11364-elf-layout-data-w6-buildsh-unwinds',
    'RE-002-i11364-sweep-unwind-data-windows',
    'RE-002-i11364-elf-layout-data-w4-workspace-unwinds',
    'RE-002-i11364-verify-unwind-data-windows',
    'RE-003-i11363-elf-data-dec25-w2',
    'RE-002-i11364-elf-layout-data-w11-lsda-catchup',
    'RE-006-i3915-orderbook-unwind-data',
    'RE-001-i3914-l1-shared-data-objects',
    'RE-002-i11364-elf-layout-data-w10-twin-unwinds',
)
FILES = ('tables.bin', 'records.tsv', 'summary.json')
HEADER = ('address\tsize\ttable_size\tsha256\ttables_offset\tnamed_by_fde\torigin_address\torigin_id\t'
          'origin_shard\torigin_source\torigin_source_offset\tcomponent\tdependency\n')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def _uleb(buf, p):
    r = s = 0
    while True:
        c = buf[p]
        p += 1
        r |= (c & 0x7f) << s
        s += 7
        if c < 0x80:
            return r, p


def _sleb(buf, p):
    r = s = 0
    while True:
        c = buf[p]
        p += 1
        r |= (c & 0x7f) << s
        s += 7
        if c < 0x80:
            return (r - (1 << s) if c & 0x40 else r), p


def lsda(buf, p0, limit=None):
    """(length, type-table entry bytes are all zero) of the LSDA at buf[p0], or None.

    Header: LPStart omitted (0xff), TType 0xff or 0x9b (+ uleb offset), call sites uleb128 (0x01)."""
    limit = len(buf) if limit is None else limit
    try:
        p = p0
        if buf[p] != 0xff or buf[p + 1] not in (0xff, 0x9b):
            return None
        tb = None
        enc = buf[p + 1]
        p += 2
        if enc == 0x9b:
            d, p = _uleb(buf, p)
            tb = p + d
        if buf[p] != 1:
            return None
        n, p = _uleb(buf, p + 1)
        end = p + n
        if n == 0 or end > limit:
            return None
        todo = []
        while p < end:
            for _ in range(3):
                _, p = _uleb(buf, p)
            a, p = _uleb(buf, p)
            if a:
                todo.append(end + a - 1)
        if p != end:
            return None
        last, filters, seen = end, set(), set()
        while todo:
            q = todo.pop()
            if q < end or q >= limit:
                return None
            if q in seen:
                continue
            seen.add(q)
            f, r = _sleb(buf, q)
            nx, r2 = _sleb(buf, r)
            last = max(last, r2)
            filters.add(f)
            if nx:
                todo.append(r + nx)
        if tb is None:
            if any(filters):
                return None
            return (last - p0, True) if last <= limit else None
        if tb < last:
            return None
        out = tb
        for f in filters:
            if f < 0:
                q = tb - f - 1
                while True:
                    v, q = _uleb(buf, q)
                    if not v:
                        break
                out = max(out, q)
        k = max([f for f in filters if f > 0], default=0)
        if out > limit or tb - 4 * k < last:
            return None
        return out - p0, not any(buf[tb - 4 * k:tb])
    except IndexError:
        return None


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        if sha(self.data) != SHA:
            raise SystemExit('node #115 digest differs')
        b = self.data
        shoff, = struct.unpack_from('<Q', b, 0x28)
        shnum, shstrndx = struct.unpack_from('<HH', b, 0x3c)
        secs = [struct.unpack_from('<IIQQQQ', b, shoff + i * 64) for i in range(shnum)]
        so = secs[shstrndx][4]
        self.secs = {b[so + n:b.index(b'\0', so + n)].decode(): (a, o, sz) for n, t, f, a, o, sz in secs}
        self.lsda_owner = self.fde_lsdas()

    def bytes(self, va, n, sec=SEC):
        a, o, sz = self.secs[sec]
        if not (a <= va and va + n <= a + sz):
            raise ValueError('outside ' + sec)
        return self.data[o + va - a:o + va - a + n]

    def table(self, va):
        a, o, sz = self.secs[SEC]
        if not a <= va < a + sz:
            return None
        return lsda(self.data, o + va - a, o + sz)

    def fde_lsdas(self):
        """{LSDA VA: function start} over every node FDE whose CIE has an 'L' augmentation."""
        b = self.data
        ea, eo, esz = self.secs['.eh_frame']
        p, cies, out = eo, {}, {}
        while p < eo + esz:
            ln, = struct.unpack_from('<I', b, p)
            if ln == 0:
                break
            cid, = struct.unpack_from('<I', b, p + 4)
            va = ea + p - eo
            if cid == 0:
                q = p + 9
                cies[va] = 'L' in b[q:b.index(b'\0', q)].decode()
            elif cies.get(va + 4 - cid):
                pc, = struct.unpack_from('<i', b, p + 8)
                al, q = _uleb(b, p + 16)
                if al:
                    off, = struct.unpack_from('<i', b, q)
                    if off:
                        out[ea + q - eo + off] = va + 8 + pc
            p += ln + 4
        return out


def rows(index, key, skip=()):
    d = json.loads(index.read_text(encoding="utf-8"))
    r = [(None, w) for w in d.get(key, [])]
    for s in d.get('shards', []):
        if s in skip:
            continue
        x = json.loads((ROOT / s).read_text(encoding="utf-8"))
        r += [(s, w) for w in x.get(key, x.get('windows', x.get('data_windows', [])))]
    return r


def source_bytes(w):
    s = w['source']
    raw = (ROOT / s['path']).read_bytes()
    if s.get('encoding') == 'hex':
        raw = bytes.fromhex(raw.decode('ascii'))
    off = s.get('offset', 0)
    return raw[off:off + s.get('length', w['size'])]


def origin_packet(w):
    path = (w.get('source') or {}).get('path', '')
    for i, p in enumerate(ORIGIN_PACKETS):
        if path.startswith('research/work-items/%s/' % p):
            return i
    return None


def text_owners():
    out = {}
    for _, w in rows(ROOT / 'research/byte-windows.json', 'windows'):
        if w.get('target') == 'node115':
            out[w['start']] = (w['component'], w.get('dependency'))
    return out


def in_cpp(lo, hi):
    return lo < CPP[1] and hi > CPP[0]


def origin_tables(node, data):
    """{table bytes: (origin VA, shard, window, offset of the table in the window's source)}."""
    out, stats = {}, Counter()
    ordered = sorted(((origin_packet(w), w['address'], s, w) for s, w in data if origin_packet(w) is not None),
                     key=lambda t: (t[0], t[1]))
    for _, _, s, w in ordered:
        lo, hi = w['address'], w['address'] + w['size']
        if in_cpp(lo, hi):
            continue
        try:
            src = source_bytes(w)
        except (OSError, ValueError):
            stats['origin window refused: source unreadable'] += 1
            continue
        if src != node.bytes(lo, w['size']):
            stats['origin window refused: source differs from node'] += 1
            continue
        for va in range(lo + (-lo) % 4, hi, 4):
            if va not in node.lsda_owner:
                continue
            got = lsda(src, va - lo)
            if not got:
                continue
            n, zero = got
            if not zero:
                stats['origin table refused: non-zero type entry'] += 1
                continue
            out.setdefault(src[va - lo:va - lo + n], (va, s, w, va - lo))
    return out, stats


def islands(node, intervals):
    a, _, sz = node.secs[SEC]
    out, pos = [], a
    for x, y in sorted(intervals):
        if x > pos:
            out.append((pos, x))
        pos = max(pos, y)
    if pos < a + sz:
        out.append((pos, a + sz))
    return out


def find(node):
    data = [(s, w) for s, w in rows(INDEX, 'data_windows', skip=(SHARD,))
            if w.get('target') == 'node115' and w.get('section') == SEC]
    origins, stats = origin_tables(node, data)
    found = []
    for x, y in islands(node, [(w['address'], w['address'] + w['size']) for _, w in data]):
        if in_cpp(x, y):
            continue
        p = x
        while p < y:
            got = node.table(p) if p % 4 == 0 else None
            if not got:
                stats['island rest: no table header in order'] += y - p
                break
            n = got[0]
            e = p + n + (-n) % 4
            if e > y:
                stats['island rest: table crosses a registered window'] += y - p
                break
            body = node.bytes(p, n)
            o = origins.get(body)
            if o is None:
                stats['open table bytes: no compiled copy'] += e - p
            elif any(node.bytes(p + n, e - p - n)):
                stats['copy refused: non-zero fill'] += 1
            elif o[0] == p:
                stats['copy refused: is the origin'] += 1
            else:
                found.append((p, n, e - p, o))
                stats['copy accepted'] += 1
            p = e
    return found, stats


def build(node):
    found, stats = find(node)
    owners = text_owners()
    tables, offs, recs, wins = bytearray(), {}, [], []
    for va, n, size, (ova, s, w, soff) in found:
        body = node.bytes(va, size)
        blob = source_bytes(w)[soff:soff + n] + bytes(size - n)
        if blob != body:
            raise SystemExit('copy at %#x differs from its origin source' % va)
        if blob not in offs:
            offs[blob] = len(tables)
            tables += blob
        fn = node.lsda_owner.get(va)
        comp, dep = owners.get(fn) or (w['component'], w.get('dependency'))
        h = sha(blob)
        win = {'id': 'node115-elf-layout-w21-lsda-%x' % va, 'target': 'node115', 'component': comp}
        if dep:
            win['dependency'] = dep
        win.update({
            'section': SEC, 'address': va, 'size': size, 'target_body_sha256': h,
            'source_kind': 'Compiled rustc 1.95.0 exception table of the origin table at %#x (window %s); '
                           'another copy in the node, then the .p2align 2 zero fill' % (ova, w['id']),
            'label': ('copy of the table at %#x, named by the FDE of %#x' % (ova, fn)) if fn is not None
                     else ('copy of the table at %#x, no FDE names it (dropped function)' % ova),
            'boundary_basis': 'Table extent from its header, call sites, actions, types and exception specs, '
                              'read in order from the open island start; fill to 4 bytes',
            'evidence': PACKET + '/records.tsv', 'relocations': None,
            'source': {'path': PACKET + '/tables.bin', 'encoding': 'binary', 'offset': offs[blob],
                       'length': size, 'body_sha256': h}})
        wins.append(win)
        recs.append('\t'.join(['%#x' % va, str(size), str(n), h, str(offs[blob]),
                               '%#x' % fn if fn is not None else '-', '%#x' % ova, w['id'],
                               s or 'research/data-windows.json', w['source']['path'],
                               str(w['source'].get('offset', 0) + soff), comp, dep or '-']))
    named = sum(1 for r in recs if r.split('\t')[5] != '-')
    summary = {'target_sha256': SHA, 'windows': len(wins), 'bytes': sum(w['size'] for w in wins),
               'named_by_fde': named, 'orphans': len(wins) - named,
               'distinct_tables': len(offs), 'tables_bin_bytes': len(tables),
               'origin_packets': dict(Counter(r.split('\t')[9].split('/')[2] for r in recs).most_common()),
               'components': dict(Counter(w['component'] for w in wins).most_common()),
               'stats': dict(sorted(stats.items()))}
    return bytes(tables), HEADER + ''.join(r + '\n' for r in recs), summary, wins


def write_index(files):
    d = json.loads(INDEX.read_text(encoding="utf-8"))
    if SHARD not in d['shards']:
        d['shards'].append(SHARD)
    for name in ('records.tsv', 'tables.bin'):
        d['evidence_sha256'][PACKET + '/' + name] = sha(files[name])
    INDEX.write_text(json.dumps(d, indent=2, ensure_ascii=False) + '\n', encoding="utf-8")


def read_committed():
    return [l.split('\t') for l in (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]]


def verify(node, tables, recs, shard):
    """Every window: node bytes = tables.bin slice = origin's compiled source table + zero fill."""
    by = {w['address']: w for w in shard['data_windows']}
    if len(by) != len(recs):
        raise AssertionError('shard and records.tsv differ in length')
    origin = {w['id']: w for _, w in rows(INDEX, 'data_windows', skip=(SHARD,))}
    for r in recs:
        va, size, n, h, off = int(r[0], 16), int(r[1]), int(r[2]), r[3], int(r[4])
        w = by[va]
        body = node.bytes(va, size)
        if sha(body) != h or w['target_body_sha256'] != h or w['size'] != size or va % 4 or in_cpp(va, va + size):
            raise AssertionError('node bytes differ at %#x' % va)
        if tables[off:off + size] != body or w['source']['offset'] != off:
            raise AssertionError('tables.bin differs at %#x' % va)
        got = node.table(va)
        if not got or got[0] != n or size != n + (-n) % 4 or any(body[n:]):
            raise AssertionError('table extent or fill differs at %#x' % va)
        fn = node.lsda_owner.get(va)
        if (r[5] == '-') != (fn is None) or (fn is not None and int(r[5], 16) != fn):
            raise AssertionError('FDE relation differs at %#x' % va)
        ova = int(r[6], 16)
        o = origin.get(r[7])
        if o is None or origin_packet(o) is None or o['source']['path'] != r[9]:
            raise AssertionError('origin window differs at %#x' % va)
        soff = ova - o['address']
        src = source_bytes(o)
        if ova not in node.lsda_owner or not 0 <= soff <= o['size'] - n or src[soff:soff + n] != body[:n] \
                or src != node.bytes(o['address'], o['size']) or lsda(src, soff) != (n, True):
            raise AssertionError('origin table differs at %#x' % va)
    return True


def load():
    return (HERE / 'tables.bin').read_bytes(), read_committed(), json.loads((ROOT / SHARD).read_text(encoding="utf-8"))


def self_test(node):
    tables, recs, shard = load()
    verify(node, tables, recs, shard)
    k = next(i for i, r in enumerate(recs) if int(r[1]) > int(r[2]))  # a table with fill
    r0 = recs[k]
    off, n, size = int(r0[4]), int(r0[2]), int(r0[1])
    controls = []
    bad = bytearray(tables)
    bad[off + n // 2] ^= 1
    controls.append(('flipped tables.bin byte', bytes(bad), recs, shard))
    bad = bytearray(tables)
    bad[off + size - 1] = 0xbb
    controls.append(('non-zero fill byte', bytes(bad), recs, shard))
    moved = [list(r) for r in recs]
    moved[k][0] = '%#x' % (int(r0[0], 16) + 4)
    sh = json.loads(json.dumps(shard))
    for w in sh['data_windows']:
        if w['address'] == int(r0[0], 16):
            w['address'] += 4
    controls.append(('window moved by four bytes', tables, moved, sh))
    org = [list(r) for r in recs]
    other = next(r for r in recs if r[7] != r0[7])
    org[k][6], org[k][7], org[k][9] = other[6], other[7], other[9]
    controls.append(('other origin table', tables, org, shard))
    fde = [list(r) for r in recs]
    j = next(i for i, r in enumerate(recs) if r[5] == '-')
    fde[j][5] = r0[0]
    controls.append(('orphan said to be named by an FDE', tables, fde, shard))
    ext = [list(r) for r in recs]
    ext[k][2] = str(n - 1)
    controls.append(('shorter table extent', tables, ext, shard))
    for name, t, r, s in controls:
        try:
            verify(node, t, r, s)
        except (AssertionError, KeyError, ValueError, StopIteration):
            print('control rejected:', name)
            continue
        raise SystemExit('control accepted: ' + name)
    print('self-test: %d controls rejected, committed windows verify' % len(controls))


def main():
    node = Node()
    if '--check' in sys.argv:
        tables, recs, shard = load()
        verify(node, tables, recs, shard)
        d = json.loads(INDEX.read_text(encoding="utf-8"))
        for name in ('tables.bin', 'records.tsv'):
            if d['evidence_sha256'].get(PACKET + '/' + name) != sha((HERE / name).read_bytes()):
                raise SystemExit('pin differs: ' + name)
        if SHARD not in d['shards']:
            raise SystemExit('shard not in index')
        print('check: %d windows, %d B, equal to node #115 and to their compiled origin tables'
              % (len(recs), sum(int(r[1]) for r in recs)))
        return
    if '--self-test' in sys.argv:
        self_test(node)
        return
    tables, tsv, summary, wins = build(node)
    files = {'tables.bin': tables, 'records.tsv': tsv.encode(),
             'summary.json': (json.dumps(summary, indent=1) + '\n').encode()}
    for name, b in files.items():
        (HERE / name).write_bytes(b)
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': [], 'data_windows': wins}, indent=1) + '\n', encoding="utf-8")
    write_index(files)
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
