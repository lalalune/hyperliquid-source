#!/usr/bin/env python3
"""Inventory the data objects that registered transport functions of node 115 reference.

For every first-party transport window in the registry (component transport, no dependency tag), decode the
target bytes with capstone and collect every RIP-relative operand that points outside executable and GOT sections.
Each target is checked against the registered data windows of every component. Static analysis of the ELF only.
Usage, from the repository root: data_refs.py [--check]
"""
import bisect
import collections
import json
import struct
import sys
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BINARY = ROOT / 'artifacts/node/115/hl-node'
SKIP = {'.text', '.plt', '.plt.got', '.plt.sec', '.got', '.got.plt', '.init', '.fini'}


def sections(blob):
    shoff, = struct.unpack_from('<Q', blob, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', blob, 0x3a)
    rows = [struct.unpack_from('<IIQQQQIIQQ', blob, shoff + i * shentsize) for i in range(shnum)]
    names = rows[shstrndx][4]
    out = []
    for r in rows:
        name = blob[names + r[0]:blob.index(0, names + r[0])].decode()
        out.append((name, r[3], r[5], r[4], r[1], r[9]))
    return out


def registry():
    files = sorted((ROOT / 'research/byte-windows').glob('*.json')) + [ROOT / 'research/byte-windows.json']
    files += [ROOT / s for s in json.loads((ROOT / 'research/byte-windows.json').read_text()).get('shards', [])
              if (ROOT / s) not in files]
    for f in files:
        d = json.loads(f.read_text())
        for r in (d if isinstance(d, list) else d.get('windows', [])):
            if isinstance(r, dict) and r.get('target') == 'node115' and 'start' in r and 'end' in r:
                yield r


def data_windows():
    out = []
    files = sorted((ROOT / 'research/data-windows').glob('*.json')) + [ROOT / 'research/data-windows.json']
    files += [ROOT / s for s in json.loads((ROOT / 'research/data-windows.json').read_text()).get('shards', [])
              if (ROOT / s) not in files]
    seen = set()
    for f in files:
        for r in json.loads(f.read_text()).get('data_windows', []):
            if r.get('id') in seen:
                continue
            seen.add(r.get('id'))
            if r.get('target') == 'node115':
                out.append((r['address'], r['address'] + r['size'], r['id'], r['component'], r.get('dependency') or ''))
    return sorted(out)


def main():
    blob = BINARY.read_bytes()
    secs = [(va, va + size, name, off) for name, va, size, off, kind, _ in sections(blob) if va and kind != 8]
    nobits = [(va, va + size, name) for name, va, size, off, kind, _ in sections(blob) if va and kind == 8]
    relative = {}
    for name, va, size, off, kind, ent in sections(blob):
        if name == '.rela.dyn':
            for i in range(0, size, 24):
                where, info, addend = struct.unpack_from('<QQq', blob, off + i)
                if info & 0xffffffff == 8:
                    relative[where] = addend

    def section(a):
        for s, e, n, _ in secs:
            if s <= a < e:
                return n
        for s, e, n in nobits:
            if s <= a < e:
                return n
        return None

    def read(a, n):
        for s, e, _, off in secs:
            if s <= a and a + n <= e:
                return blob[off + a - s:off + a - s + n]
        return b''

    windows = sorted({r['start']: r for r in registry()
                      if r.get('component') == 'transport' and not r.get('dependency')}.values(), key=lambda r: r['start'])
    covered = data_windows()
    starts = [c[0] for c in covered]
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    users = collections.defaultdict(set)
    for w in windows:
        code = read(w['start'], w['end'] - w['start'])
        for insn in cs.disasm(code, w['start']):
            for op in insn.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    a = insn.address + insn.size + op.mem.disp
                    if section(a) not in SKIP and section(a) is not None:
                        users[a].add(w['start'])
    rows = []
    for a in sorted(users):
        i = bisect.bisect_right(starts, a) - 1
        hit = covered[i] if i >= 0 and covered[i][0] <= a < covered[i][1] else None
        kind = ''
        sec = section(a)
        if sec == '.data.rel.ro' and a in relative:
            text = relative[a]
            length, = struct.unpack('<Q', read(a + 8, 8) or bytes(8))
            raw = read(text, length) if 0 < length < 256 else b''
            if raw.endswith(b'.rs') and section(text) == '.rodata':
                line, col = struct.unpack('<II', read(a + 16, 8))
                kind = 'location %s:%d:%d' % (raw.decode(errors='replace'), line, col)
            else:
                kind = 'pointer to %s' % (section(text) or '?')
        elif sec == '.rodata':
            raw = read(a, 24)
            kind = 'bytes ' + raw.split(bytes(1))[0][:24].decode('ascii', 'replace').encode('unicode_escape').decode()
        rows.append((a, sec, len(users[a]), hit[2] if hit else '', (hit[3] + ('/' + hit[4] if hit[4] else '')) if hit else '',
                     kind, ' '.join(hex(u) for u in sorted(users[a])[:4])))
    lines = ['address\tsection\tconsumers\tdata_window\twindow_owner\tcontent\tfirst_consumers']
    lines += ['%s\t%s\t%d\t%s\t%s\t%s\t%s' % (hex(r[0]), r[1], r[2], r[3], r[4], r[5].replace('\t', ' '), r[6]) for r in rows]
    text = '\n'.join(lines) + '\n'
    summary = collections.Counter()
    for r in rows:
        group = r[1] + (' location' if r[5].startswith('location') else '')
        summary[group, 'targets'] += 1
        summary[group, 'covered'] += bool(r[3])
    out = ['group\ttargets\tcovered']
    for g in sorted({k[0] for k in summary}):
        out.append('%s\t%d\t%d' % (g, summary[g, 'targets'], summary[g, 'covered']))
    out.append('total\t%d\t%d' % (len(rows), sum(bool(r[3]) for r in rows)))
    out.append('consumer windows\t%d\t' % len(windows))
    crates = collections.Counter()
    for r in rows:
        if r[5].startswith('location '):
            path = r[5][len('location '):].rsplit(':', 2)[0]
            crates['vendored ' + path.split('z_vendor/')[1].split('/')[0] if 'z_vendor/' in path
                   else 'sysroot' if path.startswith('/rustc/') else path.split('/')[0]] += 1
    for name, n in sorted(crates.items(), key=lambda kv: (-kv[1], kv[0])):
        out.append('location crate %s\t%d\t' % (name, n))
    stext = '\n'.join(out) + '\n'
    if '--check' in sys.argv:
        ok = (PACKET / 'references.tsv').read_text() == text and (PACKET / 'summary.tsv').read_text() == stext
        print('check', 'OK' if ok else 'DIFFERS')
        return 0 if ok else 1
    (PACKET / 'references.tsv').write_text(text)
    (PACKET / 'summary.tsv').write_text(stext)
    print(stext, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
