#!/usr/bin/env python3
"""Census of trait-vtable-shaped tables in .data.rel.ro of hl-node #115 that hold an abci slot.

Reads the ELF as data. Run from the repository root.
  census.py --seeds      write seeds.txt: abci first-party window starts in the current registry
  census.py              write tables.tsv and targets.tsv from seeds.txt, the ELF and the current registry
  census.py --check      recompute the ELF-derived columns of tables.tsv and compare them with the file
"""
import glob
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, 'tools')
from x86_115 import load_image

HERE = Path(__file__).resolve().parent


def registry():
    out = {}
    for p in sorted(glob.glob('research/byte-windows/*.json')):
        for w in json.load(open(p)).get('windows', []):
            if w['target'] == 'node115':
                out[w['start']] = (w['component'], w.get('dependency'))
    return out


def tables(img):
    """Yield (va, drop, size, align, methods): drop then size then align, then relocated FDE starts."""
    rel = img.relative()
    ro = img.named['.data.rel.ro']
    lo, hi = ro['address'], ro['address'] + ro['size']
    fstart = set(img.starts)

    def word(va):
        return struct.unpack_from('<Q', img.blob, img.offset(va))[0]

    def header(va):
        if va + 8 in rel or va + 16 in rel:
            return None
        size, align = word(va + 8), word(va + 16)
        if align and align & (align - 1) == 0 and align <= 4096 and size % align == 0 and size < 1 << 32:
            return size, align
        return None

    va = lo
    while va < hi - 24:
        drop = rel.get(va)
        hdr = header(va)
        if hdr and (drop in fstart or (va not in rel and word(va) == 0)) and rel.get(va + 24) in fstart:
            methods = []
            s = va + 24
            while s < hi and rel.get(s) in fstart:
                if methods and header(s) and rel.get(s + 24) in fstart:
                    break
                methods.append(rel[s])
                s += 8
            yield va, drop or 0, hdr[0], hdr[1], methods
            va = s
            continue
        va += 8


def main():
    img = load_image()
    if '--seeds' in sys.argv:
        reg = registry()
        seeds = sorted(s for s, (c, d) in reg.items() if c == 'abci' and not d)
        (HERE / 'seeds.txt').write_text(''.join('%#x\n' % s for s in seeds), encoding="utf-8")
        print('seeds', len(seeds))
        return
    seeds = {int(x, 16) for x in (HERE / 'seeds.txt').read_text(encoding="utf-8").split()}
    rows = [t for t in tables(img) if seeds & set(t[4] + [t[1]])]
    elf = ['%#x\t%#x\t%d\t%d\t%s' % (va, d, sz, al, ','.join('%#x' % m for m in ms)) for va, d, sz, al, ms in rows]
    if '--check' in sys.argv:
        have = [l.split('\t')[:5] for l in (HERE / 'tables.tsv').read_text(encoding="utf-8").splitlines()[1:]]
        want = [l.split('\t') for l in elf]
        print('tables', len(want), 'equal' if have == want else 'DIFFER')
        sys.exit(0 if have == want else 1)
    reg = registry()
    lines = ['va\tdrop\tsize\talign\tmethods\tall_slots_compared\tcomponents']
    missing = {}
    full = 0
    for line, (va, d, sz, al, ms) in zip(elf, rows):
        slots = ms + ([d] if d else [])
        done = all(f in reg for f in slots)
        full += done
        comps = sorted({reg[f][1] or reg[f][0] for f in slots if f in reg})
        lines.append('%s\t%s\t%s' % (line, 'yes' if done else 'no', ','.join(comps)))
        for f in slots:
            if f not in reg:
                missing.setdefault(f, []).append(va)
    (HERE / 'tables.tsv').write_text('\n'.join(lines) + '\n', encoding="utf-8")
    t = ['start\tbytes\ttables\tfirst_table']
    for f in sorted(missing, key=lambda f: (-len(missing[f]), f)):
        t.append('%#x\t%d\t%d\t%#x' % (f, img.fde_ends[f] - f, len(missing[f]), min(missing[f])))
    (HERE / 'targets.tsv').write_text('\n'.join(t) + '\n', encoding="utf-8")
    print('seeds', len(seeds))
    print('tables with an abci slot', len(rows))
    print('tables with every drop and method slot compared', full)
    print('uncompared slot targets', len(missing), 'bytes', sum(img.fde_ends[f] - f for f in missing))
    import collections
    print('methods per table', sorted(collections.Counter(len(r[4]) for r in rows).items()))
    print('tables with a drop function', sum(1 for r in rows if r[1]))
    mix = collections.Counter((l.split(chr(9))[5], l.split(chr(9))[6]) for l in lines[1:])
    for (done, comps), n in mix.most_common():
        print('compared=%s components=%s tables=%d' % (done, comps, n))


if __name__ == '__main__':
    main()
