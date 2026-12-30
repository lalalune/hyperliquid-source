#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w18: other codegen-unit copies of compiled .data.rel.ro objects.

MIT. rustc emits a private relocated constant (a vtable, a `core::panic::Location`, a `&str`
array, ...) into every codegen unit that uses it, so one compiled object can occur several
times in node #115 `.data.rel.ro`. Other packets registered one copy each, from compiled
objects. This packet registers the other copies, with the compiled bytes of the registered
copy as the source. Pointer words are zero in both (R_X86_64_RELATIVE, addend in .rela.dyn).

A copy is accepted only if all of these hold:
  - its bytes equal a registered node115 `.data.rel.ro` window of at least MIN (16) bytes and
    more than one distinct byte value, from a rustc-compiled source (C/C++ origins and
    `artifacts/` excerpts are left out) whose bytes equal its own node bytes;
  - it lies fully inside bytes that no data window holds, with the origin's alignment mod 8;
  - its .rela.dyn slots are exactly the origin's (same offsets, all R_X86_64_RELATIVE);
  - every slot points at the same thing as the origin's slot: the same addend, or
      .text:   both targets start node115 .text windows that compare with no non-relocation
               difference, of equal size and equal compiled source digest (one function,
               compiled once per codegen unit);
      .rodata: equal node bytes over the registered .rodata window at the origin target, or,
               for a (ptr, len) pair, over `len` bytes;
  - its first byte is used: the target of a rip-relative operand (ModRM mod=00 rm=101, disp32
    last) inside a matched node115 .text window, or the addend of a .rela.dyn RELATIVE slot
    inside a data window of another shard;
  - its end is bounded: the open island ends there, another rip-relative operand or RELATIVE
    addend targets it, or only zero bytes follow up to one of those two points.
Overlapping copies keep the lower address, then the longer origin.

  register.py              import -> objects.bin, records.json, records.tsv, summary.json, shard, pins
  register.py --check      verify every committed window against the node and its origin again
  register.py --self-test  corruption controls
"""
import bisect
import hashlib
import importlib.util
import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location(
    'w17_register', ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w17-rodata-dup-constants/register.py')
W17 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(W17)
sys.path.insert(0, str(ROOT / 'tools'))
from packet_files import replaced  # noqa: E402
SHA = W17.SHA
PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-layout-data-w18-relro-dup-objects.json'
INDEX = ROOT / 'research/data-windows.json'
SEC = '.data.rel.ro'
MIN = 16
R_RELATIVE = 8
FILES = ('objects.bin', 'records.json', 'records.tsv', 'summary.json')


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Node(W17.Node):
    def __init__(self):
        super().__init__()
        a, o, sz = self.secs['.rela.dyn']
        self.rel = {}
        for i in range(sz // 24):
            off, info, add = struct.unpack_from('<QQq', self.data, o + 24 * i)
            self.rel[off] = (info & 0xffffffff, add)
        self.addends = Counter(v[1] for v in self.rel.values() if v[0] == R_RELATIVE)

    def secof(self, va):
        for n in ('.text', '.rodata', '.data.rel.ro', '.data'):
            a, _, sz = self.secs[n]
            if a <= va < a + sz:
                return n
        return None

    def slots(self, va, n):
        """[(offset, type, addend)] of every .rela.dyn slot whose 8 bytes touch [va, va+n)."""
        return [(q - va, self.rel[q][0], self.rel[q][1]) for q in range(va - va % 8 - 8, va + n, 8)
                if q in self.rel and q + 8 > va]

    def rip_refs(self, sec):
        """{target VA: [operand VA]} of rip-relative disp32 operands in .text that land in `sec`."""
        import numpy as np
        a, o, sz = self.secs['.text']
        u = np.frombuffer(self.data[o:o + sz], dtype=np.uint8)
        d = (u[1:-3].astype(np.int64) | (u[2:-2].astype(np.int64) << 8) | (u[3:-1].astype(np.int64) << 16)
             | (u[4:].astype(np.int64) << 24))
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        pos = np.arange(1, len(u) - 3, dtype=np.int64)
        sa, _, ss = self.secs[sec]
        tgt = pos + a + 4 + d
        keep = ((u[:-4] & 0xc7) == 5) & (tgt >= sa) & (tgt < sa + ss)
        out = defaultdict(list)
        for p, v in zip(pos[keep].tolist(), tgt[keep].tolist()):
            out[v].append(a + p)
        return out


def matched_text():
    """{start: (end, compiled source body sha256, id, component, dependency, registry row)} of matched .text windows."""
    cov = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text(encoding="utf-8"))['windows']
    meta = {w['id']: w for _, w in W17.rows(ROOT / 'research/byte-windows.json', 'windows')}
    out = {}
    for w in cov:
        if (w['target'] == 'node115' and w['relocation_qualified'] and not w['non_relocation_difference_offsets']
                and w['id'] in meta):
            m = meta[w['id']]
            out[w['start']] = (w['end'], m['source'].get('body_sha256'), w['id'], m['component'], m.get('dependency'), m)
    return out


def compiled(row):
    """Digests of the bodies registered for a window, now and before later packets filled its address fields."""
    found = set()
    while row is not None:
        found.add(row['source'].get('body_sha256'))
        row = replaced(row)
    return found - {None}


def same_target(node, text, rodata, ao, ac, body, off):
    """None if slot addends ao (origin) and ac (copy) name the same compiled object, else a reason."""
    so = node.secof(ao)
    if so != node.secof(ac):
        return 'target sections differ'
    if so == '.text':
        a, c = text.get(ao), text.get(ac)
        if not a or not c:
            return '.text target is not a matched window start'
        if a[0] - ao != c[0] - ac or a[1] != c[1] and not compiled(a[5]) & compiled(c[5]) or not a[1]:
            return '.text target compiles from another source'
        return None
    if so == '.rodata':
        n = rodata.get(ao)
        if n is None and off + 16 <= len(body):
            n, = struct.unpack_from('<Q', body, off + 8)
            if not 0 < n < 1 << 20:
                n = None
        if n is None:
            return '.rodata target extent unknown'
        if node.bytes('.rodata', ao, n) != node.bytes('.rodata', ac, n):
            return '.rodata target bytes differ'
        return None
    return 'target in %s' % so


def find(node):
    data = [(s, w) for s, w in W17.rows(INDEX, 'data_windows', skip=(SHARD,)) if w.get('target') == 'node115']
    own = [(s, w) for s, w in data if w['section'] == SEC]
    isl = W17.islands(node, [(w['address'], w['address'] + w['size']) for _, w in own], SEC)
    iend = {y for _, y in isl}
    blob, pos = bytearray(), []
    for x, y in isl:
        pos.append((len(blob), x, y))
        blob += node.bytes(SEC, x, y - x) + b'\xfe\xed\xfa\xce\x99' * 4
    blob = bytes(blob)
    starts = [p for p, _, _ in pos]
    stats = Counter()
    origins = defaultdict(list)
    for s, w in own:
        if w['size'] < MIN or w['source']['path'].startswith('artifacts/'):
            continue
        kind = ((w.get('source_kind') or '') + ' ' + (w.get('label') or '')).lower()
        if w.get('dependency') == 'native-libraries' or 'gcc' in kind or 'c++' in kind:
            stats['origin refused: C/C++ object (rustc only)'] += 1
            continue
        body = node.bytes(SEC, w['address'], w['size'])
        if len(set(body)) <= 1:
            continue
        try:
            src = W17.source_bytes(w)
        except (OSError, ValueError):
            stats['origin refused: source unreadable'] += 1
            continue
        if src != body:
            stats['origin refused: source differs from node'] += 1
            continue
        sl = node.slots(w['address'], w['size'])
        if any(t != R_RELATIVE or o < 0 or o + 8 > w['size'] for o, t, _ in sl):
            stats['origin refused: slot not a whole RELATIVE word'] += 1
            continue
        origins[body].append((sl, s, w))
    text = matched_text()
    tstart = sorted(text)
    rodata = {w['address']: w['size'] for _, w in data if w['section'] == '.rodata'}
    # RELATIVE slots inside data windows of other shards: addend -> (slot VA, window)
    held = sorted(((w['address'], w['address'] + w['size'], w) for _, w in data), key=lambda h: (h[0], h[1]))
    hstart = [h[0] for h in held]
    data_refs = defaultdict(list)
    for q, (t, add) in node.rel.items():
        if t != R_RELATIVE or not node.secs[SEC][0] <= add < node.secs[SEC][0] + node.secs[SEC][2]:
            continue
        k = bisect.bisect_right(hstart, q) - 1
        if k >= 0 and held[k][0] <= q and q + 8 <= held[k][1]:
            data_refs[add].append((q, held[k][2]))
    refs = node.rip_refs(SEC)

    def consumer(va):
        for p in sorted(refs.get(va, ())):
            k = bisect.bisect_right(tstart, p) - 1
            if k >= 0 and tstart[k] <= p and p + 4 <= text[tstart[k]][0]:
                t = text[tstart[k]]
                return {'kind': 'rip', 'at': p, 'id': t[2], 'component': t[3], 'dependency': t[4]}
        for q, w in sorted(data_refs.get(va, ()), key=lambda r: r[0]):
            return {'kind': 'relative', 'at': q, 'id': w['id'], 'component': w['component'],
                    'dependency': w.get('dependency')}
        return None

    hits = defaultdict(list)
    for body, group in origins.items():
        i = blob.find(body)
        while i >= 0:
            k = bisect.bisect_right(starts, i) - 1
            off, x, y = pos[k]
            va = x + i - off
            if va + len(body) <= y:
                for sl, s, w in group:
                    if va % 8 == w['address'] % 8:
                        hits[va].append((body, sl, s, w))
            i = blob.find(body, i + 1)
    out, last = [], -1
    for va in sorted(hits):
        if va < last:
            stats['copy refused: overlaps an accepted copy'] += 1
            continue
        why = None
        for body, sl, s, w in sorted(hits[va], key=lambda h: (-len(h[0]), h[3]['id'])):
            end = va + len(body)
            mine = node.slots(va, len(body))
            if [(o, t) for o, t, _ in mine] != [(o, t) for o, t, _ in sl]:
                why = why or 'copy refused: .rela.dyn slots differ from the origin'
                continue
            bad = None
            for (o, _, ao), (_, _, ac) in zip(sl, mine):
                if ao != ac:
                    bad = same_target(node, text, rodata, ao, ac, body, o)
                    if bad:
                        break
            if bad:
                why = why or 'copy refused: ' + bad
                continue
            c = consumer(va)
            if c is None:
                why = why or 'copy refused: no matched consumer'
                continue
            q, basis = end, None
            while True:
                if q in iend:
                    basis = 'open island ends'
                elif q in refs or node.addends.get(q):
                    basis = 'next referenced address'
                if basis or q - end >= 16 or node.bytes(SEC, q, 1) != b'\0':
                    break
                q += 1
            if basis is None:
                why = why or 'copy refused: end not bounded'
                continue
            if q > end:
                basis = 'zero padding, then ' + basis
            out.append((va, body, s, w, mine, c, basis))
            last = end
            stats['copy accepted'] += 1
            why = None
            break
        if why:
            stats[why] += 1
    return out, stats


def build(node):
    found, stats = find(node)
    objs, offs, recs, tsv, wins = bytearray(), {}, [], [], []
    for va, body, s, w, slots, c, basis in found:
        if body not in offs:
            offs[body] = len(objs)
            objs += body
        h = sha(body)
        rel = [{'offset': o, 'width': 8, 'kind': R_RELATIVE, 'addend': a} for o, _, a in slots]
        win = {'id': 'node115-elf-layout-w18-relro-%x' % va, 'target': 'node115', 'component': c['component']}
        if c['dependency']:
            win['dependency'] = c['dependency']
        win.update({
            'section': SEC, 'address': va, 'size': len(body), 'target_body_sha256': h,
            'source_kind': 'Compiled relocated object of the origin window %s (%s); another copy in the node '
                           '(codegen unit or object); RELATIVE words zero, addends from #115 .rela.dyn, each '
                           'naming the same compiled object as the origin slot' % (w['id'], (w.get('source_kind') or '')[:80]),
            'label': 'copy of %s, used at 0x%x by %s' % (w['id'], c['at'], c['id']),
            'boundary_basis': 'Origin extent; first byte is used by a matched window (%s); %s' % (c['kind'], basis),
            'evidence': PACKET + '/records.json',
            'relocations': {'path': PACKET + '/records.json', 'pointer': ['records', len(recs), 'relocations']},
            'source': {'path': PACKET + '/objects.bin', 'encoding': 'binary', 'offset': offs[body],
                       'length': len(body), 'body_sha256': h}})
        wins.append(win)
        osl = node.slots(w['address'], w['size'])
        recs.append({'address': va, 'size': len(body), 'sha256': h, 'objects_offset': offs[body],
                     'origin': w['id'], 'origin_shard': s or 'research/data-windows.json',
                     'origin_source': w['source']['path'], 'origin_offset': w['source'].get('offset', 0),
                     'origin_address': w['address'],
                     'consumer': c, 'boundary': basis, 'relocations': rel,
                     'slot_targets': [{'offset': o, 'origin_addend': ao, 'copy_addend': ac,
                                       'basis': 'same addend' if ao == ac else node.secof(ac) + ' equivalent'}
                                      for (o, _, ao), (_, _, ac) in zip(osl, slots)]})
        tsv.append('\t'.join(['%#x' % va, str(len(body)), h, str(offs[body]), w['id'], '%#x' % w['address'],
                              str(len(slots)), c['kind'], '%#x' % c['at'], c['id'], c['component'], basis]))
    header = 'address\tsize\tsha256\tobjects_offset\torigin_id\torigin_address\tslots\tconsumer_kind\tconsumer_at\tconsumer\tcomponent\tboundary\n'
    summary = {'target_sha256': SHA, 'windows': len(wins), 'bytes': sum(w['size'] for w in wins),
               'relocation_slots': sum(len(r['relocations']) for r in recs),
               'distinct_objects': len(offs), 'objects_bin_bytes': len(objs), 'min_size': MIN,
               'components': dict(Counter(w['component'] for w in wins).most_common()),
               'stats': dict(sorted(stats.items()))}
    records = {'target_sha256': SHA, 'section': SEC, 'records': recs}
    return (bytes(objs), (json.dumps(records, indent=1) + '\n').encode(), (header + ''.join(r + '\n' for r in tsv)).encode(),
            summary, wins)


def write_index(files):
    d = json.loads(INDEX.read_text(encoding="utf-8"))
    if SHARD not in d['shards']:
        d['shards'].append(SHARD)
    for name in ('objects.bin', 'records.json', 'records.tsv'):
        d['evidence_sha256'][PACKET + '/' + name] = sha(files[name])
    INDEX.write_text(json.dumps(d, indent=2) + '\n', encoding="utf-8")


def verify(node, objs, records, shard):
    """Every window: node bytes = objects.bin slice = origin's compiled source; slots = .rela.dyn;
    every slot names the origin slot's object; the consumer still uses the first byte."""
    by = {w['address']: w for w in shard['data_windows']}
    recs = records['records']
    if len(by) != len(recs):
        raise AssertionError('shard and records.json differ in length')
    data = [(s, w) for s, w in W17.rows(INDEX, 'data_windows', skip=(SHARD,)) if w.get('target') == 'node115']
    origin = {w['id']: w for _, w in data}
    text = matched_text()
    rodata = {w['address']: w['size'] for _, w in data if w['section'] == '.rodata'}
    for i, r in enumerate(recs):
        va, n, h, off = r['address'], r['size'], r['sha256'], r['objects_offset']
        w = by[va]
        body = node.bytes(SEC, va, n)
        if sha(body) != h or w['target_body_sha256'] != h or w['size'] != n:
            raise AssertionError('node bytes differ at %#x' % va)
        if objs[off:off + n] != body or w['source']['offset'] != off:
            raise AssertionError('objects.bin differs at %#x' % va)
        o = origin.get(r['origin'])
        if o is None or W17.source_bytes(o) != body or o['address'] != r['origin_address']:
            raise AssertionError('origin source differs at %#x' % va)
        mine, osl = node.slots(va, n), node.slots(o['address'], o['size'])
        if [{'offset': a, 'width': 8, 'kind': t, 'addend': d} for a, t, d in mine] != r['relocations']:
            raise AssertionError('relocations differ from .rela.dyn at %#x' % va)
        if [(a, t) for a, t, _ in mine] != [(a, t) for a, t, _ in osl]:
            raise AssertionError('slot layout differs from origin at %#x' % va)
        for (a, _, ao), (_, _, ac) in zip(osl, mine):
            if ao != ac and same_target(node, text, rodata, ao, ac, body, a):
                raise AssertionError('slot target differs from origin at %#x+%d' % (va, a))
        c = r['consumer']
        if c['kind'] == 'rip':
            disp, = struct.unpack('<i', node.bytes('.text', c['at'], 4))
            if (node.bytes('.text', c['at'] - 1, 1)[0] & 0xc7) != 5 or c['at'] + 4 + disp != va:
                raise AssertionError('consumer operand differs at %#x' % va)
        elif node.rel.get(c['at']) != (R_RELATIVE, va):
            raise AssertionError('consumer slot differs at %#x' % va)
        if w['relocations']['pointer'] != ['records', i, 'relocations']:
            raise AssertionError('relocation pointer differs at %#x' % va)
    return True


def load():
    return ((HERE / 'objects.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(encoding="utf-8")),
            json.loads((ROOT / SHARD).read_text(encoding="utf-8")))


def self_test(node):
    objs, records, shard = load()
    verify(node, objs, records, shard)
    recs = records['records']
    r0 = recs[0]
    controls = []
    bad = bytearray(objs)
    bad[r0['objects_offset'] + r0['size'] // 2] ^= 1
    controls.append(('flipped objects.bin byte', bytes(bad), records, shard))

    def edited(fn):
        x = json.loads(json.dumps(records))
        fn(x['records'])
        return x
    sh = json.loads(json.dumps(shard))
    sh['data_windows'][0]['address'] += 8
    controls.append(('window moved by 8 bytes', objs, edited(lambda r: r[0].update(address=r[0]['address'] + 8)), sh))
    rip = next(i for i, r in enumerate(recs) if r['consumer']['kind'] == 'rip')
    controls.append(('consumer operand moved', objs,
                     edited(lambda r: r[rip]['consumer'].update(at=r[rip]['consumer']['at'] + 1)), shard))
    k = next(i for i, r in enumerate(recs) if r['relocations'])
    controls.append(('relocation addend changed', objs,
                     edited(lambda r: r[k]['relocations'][0].update(addend=r[k]['relocations'][0]['addend'] + 8)), shard))
    other = next(r['origin'] for r in recs if r['origin'] != r0['origin'])
    controls.append(('other origin', objs, edited(lambda r: r[0].update(origin=other)), shard))
    for name, o, r, s in controls:
        try:
            verify(node, o, r, s)
        except (AssertionError, KeyError, ValueError, IndexError, StopIteration):
            print('control rejected:', name)
            continue
        raise SystemExit('control accepted: ' + name)
    # a .text-equivalence false positive: two different functions must not compare equal
    text = matched_text()
    starts = sorted(text)
    pair = next((a, b_) for a, b_ in zip(starts, starts[1:]) if text[a][1] != text[b_][1])
    if same_target(node, text, {}, pair[0], pair[1], b'', 0) is None:
        raise SystemExit('control accepted: two different functions compare equal')
    print('control rejected: two different functions compare equal')
    print('self-test: %d controls rejected, committed windows verify' % (len(controls) + 1))


def main():
    node = Node()
    if '--check' in sys.argv:
        objs, records, shard = load()
        verify(node, objs, records, shard)
        d = json.loads(INDEX.read_text(encoding="utf-8"))
        for name in ('objects.bin', 'records.json', 'records.tsv'):
            if d['evidence_sha256'].get(PACKET + '/' + name) != sha((HERE / name).read_bytes()):
                raise SystemExit('pin differs: ' + name)
        print('check: %d windows, %d B, equal to node #115 and to their compiled origins'
              % (len(records['records']), sum(r['size'] for r in records['records'])))
        return
    if '--self-test' in sys.argv:
        self_test(node)
        return
    objs, records, tsv, summary, wins = build(node)
    files = {'objects.bin': objs, 'records.json': records, 'records.tsv': tsv,
             'summary.json': (json.dumps(summary, indent=1) + '\n').encode()}
    for name, b in files.items():
        (HERE / name).write_bytes(b)
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': [], 'data_windows': wins}, indent=1) + '\n', encoding="utf-8")
    write_index(files)
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
