#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w17: other CGU copies of compiled .rodata constants.

MIT. rustc gives every codegen unit that uses a private constant its own copy
(`.rodata..Lanon.*`), so one compiled constant can occur many times in node #115 `.rodata`.
Other packets registered one copy each, from compiled objects. This packet registers the
other copies, with the compiled bytes of the registered copy as the source.

A copy is accepted only if all of these hold:
  - its bytes equal a registered node115 `.rodata` window of at least MIN (16) bytes and more
    than one distinct byte value, compiled by rustc (C/C++ origins are left out: shorter or
    foreign-language constants can equal by value alone), and that window's source bytes (a compiled object, never a node
    excerpt) equal its own node bytes;
  - jump tables are excluded (their cells are relative to the table address);
  - the copy lies fully inside bytes that no data window holds;
  - its first byte is the target of a rip-relative operand (ModRM mod=00 rm=101, disp32 at the
    end of the instruction) inside a node115 .text window that compares with no non-relocation
    difference (research/catalogue/byte-coverage.json);
  - its end is bounded: it ends where the open island ends, or at the target of another
    rip-relative operand, or after only zero bytes that reach one of those two points.
Overlapping copies keep the one with the lower address, then the longer one.

  register.py              import -> consts.bin, records.tsv, summary.json, shard and pins
  register.py --check      verify every committed window against the node and its origin again
  register.py --self-test  corruption controls
"""
import bisect
import hashlib
import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-layout-data-w17-rodata-dup-constants.json'
INDEX = ROOT / 'research/data-windows.json'
MIN = 16
FILES = ('consts.bin', 'records.tsv', 'summary.json')


def sha(b):
    return hashlib.sha256(b).hexdigest()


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

    def bytes(self, sec, va, n):
        a, o, sz = self.secs[sec]
        if not (a <= va and va + n <= a + sz):
            raise ValueError('outside ' + sec)
        return self.data[o + va - a:o + va - a + n]

    def rip_targets(self):
        """{target VA: [operand VA]} of every disp32 in .text whose preceding byte is a rip-relative ModRM,
        taking the disp32 as the last field of its instruction."""
        a, o, sz = self.secs['.text']
        t = self.data[o:o + sz]
        out = defaultdict(list)
        import numpy as np
        u = np.frombuffer(t, dtype=np.uint8)
        d = (u[1:-3].astype(np.int64) | (u[2:-2].astype(np.int64) << 8) | (u[3:-1].astype(np.int64) << 16)
             | (u[4:].astype(np.int64) << 24))
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        pos = np.arange(1, len(u) - 3, dtype=np.int64)
        rip = (u[:-4] & 0xc7) == 5
        ra, rs = self.secs['.rodata'][0], self.secs['.rodata'][2]
        tgt = pos + a + 4 + d
        keep = rip & (tgt >= ra) & (tgt < ra + rs)
        for p, v in zip(pos[keep].tolist(), tgt[keep].tolist()):
            out[v].append(a + p)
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


def matched_text():
    cov = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text(encoding="utf-8"))['windows']
    meta = {w['id']: w for _, w in rows(ROOT / 'research/byte-windows.json', 'windows')}
    out = []
    for w in cov:
        if (w['target'] == 'node115' and w['relocation_qualified'] and not w['non_relocation_difference_offsets']
                and w['id'] in meta):
            m = meta[w['id']]
            out.append((w['start'], w['end'], w['id'], m['component'], m.get('dependency')))
    out.sort()
    return out


def islands(node, intervals, sec):
    a, _, sz = node.secs[sec]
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
            if w.get('target') == 'node115' and w['section'] == '.rodata']
    isl = islands(node, [(w['address'], w['address'] + w['size']) for _, w in data], '.rodata')
    ist = [x for x, _ in isl]
    iend = {y for _, y in isl}
    blob, pos = bytearray(), []
    for x, y in isl:
        pos.append((len(blob), x, y))
        blob += node.bytes('.rodata', x, y - x) + b'\xfe\xed\xfa\xce\x99' * 4
    blob = bytes(blob)
    starts = [p for p, _, _ in pos]
    origins, stats = {}, Counter()
    for s, w in data:
        if w['size'] < MIN:
            continue
        body = node.bytes('.rodata', w['address'], w['size'])
        if len(set(body)) <= 1 or body in origins:
            continue
        kind = (w.get('source_kind') or '') + ' ' + (w.get('label') or '')
        if 'jump' in kind.lower() or w['source']['path'].startswith('artifacts/'):
            stats['origin refused: jump table or node excerpt'] += 1
            continue
        if w.get('dependency') == 'native-libraries' or 'GCC' in kind or 'gcc' in kind:
            stats['origin refused: C/C++ object (rustc consumers only)'] += 1
            continue
        try:
            src = source_bytes(w)
        except (OSError, ValueError):
            stats['origin refused: source unreadable'] += 1
            continue
        if src != body:
            stats['origin refused: source differs from node'] += 1
            continue
        origins[body] = (s, w)
    refs = node.rip_targets()
    text = matched_text()
    tstart = [t[0] for t in text]

    def consumer(va):
        for p in sorted(refs.get(va, ())):
            k = bisect.bisect_right(tstart, p) - 1
            if k >= 0 and text[k][0] <= p and p + 4 <= text[k][1]:
                return p, text[k]
        return None

    hits = {}
    for body, (s, w) in origins.items():
        i = blob.find(body)
        while i >= 0:
            k = bisect.bisect_right(starts, i) - 1
            off, x, y = pos[k]
            va = x + i - off
            if va + len(body) <= y:
                hits.setdefault(va, []).append((body, s, w))
            i = blob.find(body, i + 1)
    out, last = [], -1
    for va in sorted(hits):
        for body, s, w in sorted(hits[va], key=lambda h: -len(h[0])):
            end = va + len(body)
            if va < last:
                stats['copy refused: overlaps an accepted copy'] += 1
                continue
            c = consumer(va)
            if c is None:
                stats['copy refused: no matched consumer'] += 1
                continue
            q, basis = end, None
            while True:
                if q in iend:
                    basis = 'open island ends'
                elif q in refs:
                    basis = 'next rip-relative operand target'
                if basis or q - end >= 16 or node.bytes('.rodata', q, 1) != b'\0':
                    break
                q += 1
            if basis is None:
                stats['copy refused: end not bounded'] += 1
                continue
            if q > end:
                basis = 'zero padding, then ' + basis
            out.append((va, body, s, w, c, basis))
            last = end
            stats['copy accepted'] += 1
            break
    return out, stats


def build(node):
    found, stats = find(node)
    consts, offs, recs, wins = bytearray(), {}, [], []
    for va, body, s, w, (op, tw), basis in found:
        if body not in offs:
            offs[body] = len(consts)
            consts += body
        h = sha(body)
        win = {'id': 'node115-elf-layout-w17-rodata-%x' % va, 'target': 'node115', 'component': tw[3]}
        if tw[4]:
            win['dependency'] = tw[4]
        win.update({
            'section': '.rodata', 'address': va, 'size': len(body), 'target_body_sha256': h,
            'source_kind': 'Compiled constant of the origin window %s (%s); another copy in the node (codegen unit or object)'
                           % (w['id'], (w.get('source_kind') or '')[:80]),
            'label': 'copy of %s, used at 0x%x by %s' % (w['id'], op, tw[2]),
            'boundary_basis': 'Origin extent; first byte is a rip-relative operand target of a matched .text window; '
                              + basis,
            'evidence': PACKET + '/records.tsv', 'relocations': None,
            'source': {'path': PACKET + '/consts.bin', 'encoding': 'binary', 'offset': offs[body],
                       'length': len(body), 'body_sha256': h}})
        wins.append(win)
        recs.append('\t'.join(['%#x' % va, str(len(body)), h, str(offs[body]), w['id'], s or 'research/data-windows.json',
                               w['source']['path'], str(w['source'].get('offset', 0)), '%#x' % op, tw[2], tw[3],
                               tw[4] or '-', basis]))
    header = 'address\tsize\tsha256\tconsts_offset\torigin_id\torigin_shard\torigin_source\torigin_offset\toperand\tconsumer\tcomponent\tdependency\tboundary\n'
    summary = {'target_sha256': SHA, 'windows': len(wins), 'bytes': sum(w['size'] for w in wins),
               'distinct_constants': len(offs), 'consts_bin_bytes': len(consts), 'min_size': MIN,
               'components': dict(Counter(w['component'] for w in wins).most_common()),
               'stats': dict(sorted(stats.items()))}
    return bytes(consts), header + ''.join(r + '\n' for r in recs), summary, wins


def write_index(files):
    d = json.loads(INDEX.read_text(encoding="utf-8"))
    if SHARD not in d['shards']:
        d['shards'].append(SHARD)
    for name in ('records.tsv', 'consts.bin'):
        d['evidence_sha256'][PACKET + '/' + name] = sha(files[name])
    INDEX.write_text(json.dumps(d, indent=2) + '\n', encoding="utf-8")


def read_committed():
    lines = (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]
    return [l.split('\t') for l in lines]


def verify(node, consts, recs, shard):
    """Every window: node bytes = consts.bin slice = origin's compiled source; consumer operand still names it."""
    by = {w['address']: w for w in shard['data_windows']}
    if len(by) != len(recs):
        raise AssertionError('shard and records.tsv differ in length')
    origin = {w['id']: w for _, w in rows(INDEX, 'data_windows', skip=(SHARD,))}
    for r in recs:
        va, n, h, off = int(r[0], 16), int(r[1]), r[2], int(r[3])
        w = by[va]
        body = node.bytes('.rodata', va, n)
        if sha(body) != h or w['target_body_sha256'] != h or w['size'] != n:
            raise AssertionError('node bytes differ at %#x' % va)
        if consts[off:off + n] != body or w['source']['offset'] != off:
            raise AssertionError('consts.bin differs at %#x' % va)
        o = origin.get(r[4])
        if o is None or source_bytes(o) != body:
            raise AssertionError('origin source differs at %#x' % va)
        op = int(r[8], 16)
        disp, = struct.unpack('<i', node.bytes('.text', op, 4))
        if (node.bytes('.text', op - 1, 1)[0] & 0xc7) != 5 or op + 4 + disp != va:
            raise AssertionError('consumer operand differs at %#x' % va)
    return True


def load():
    return ((HERE / 'consts.bin').read_bytes(), read_committed(),
            json.loads((ROOT / SHARD).read_text(encoding="utf-8")))


def self_test(node):
    consts, recs, shard = load()
    verify(node, consts, recs, shard)
    r0 = recs[0]
    off, n = int(r0[3]), int(r0[1])
    controls = []
    bad = bytearray(consts)
    bad[off + n // 2] ^= 1
    controls.append(('flipped consts.bin byte', bytes(bad), recs, shard))
    moved = [list(r) for r in recs]
    moved[0][0] = '%#x' % (int(r0[0], 16) + 1)
    sh = json.loads(json.dumps(shard))
    sh['data_windows'][0]['address'] += 1
    controls.append(('window moved by one byte', consts, moved, sh))
    op = [list(r) for r in recs]
    op[0][8] = '%#x' % (int(r0[8], 16) + 1)
    controls.append(('consumer operand moved', consts, op, shard))
    org = [list(r) for r in recs]
    org[0][4] = recs[-1][4] if recs[-1][4] != r0[4] else 'node115-missing'
    controls.append(('other origin', consts, org, shard))
    for name, c, r, s in controls:
        try:
            verify(node, c, r, s)
        except (AssertionError, KeyError, ValueError):
            print('control rejected:', name)
            continue
        raise SystemExit('control accepted: ' + name)
    print('self-test: %d controls rejected, committed windows verify' % len(controls))


def main():
    node = Node()
    if '--check' in sys.argv:
        consts, recs, shard = load()
        verify(node, consts, recs, shard)
        files = {'consts.bin': consts, 'records.tsv': (HERE / 'records.tsv').read_bytes()}
        d = json.loads(INDEX.read_text(encoding="utf-8"))
        for name, b in files.items():
            if d['evidence_sha256'].get(PACKET + '/' + name) != sha(b):
                raise SystemExit('pin differs: ' + name)
        print('check: %d windows, %d B, equal to node #115 and to their compiled origins'
              % (len(recs), sum(int(r[1]) for r in recs)))
        return
    if '--self-test' in sys.argv:
        self_test(node)
        return
    consts, tsv, summary, wins = build(node)
    files = {'consts.bin': consts, 'records.tsv': tsv.encode(),
             'summary.json': (json.dumps(summary, indent=1) + '\n').encode()}
    for name, b in files.items():
        (HERE / name).write_bytes(b)
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': [], 'data_windows': wins}, indent=1) + '\n', encoding="utf-8")
    write_index(files)
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
