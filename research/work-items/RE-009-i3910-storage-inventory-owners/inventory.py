"""Owner-checked function inventory of the node #115 storage component (issue 3910).

Static analysis only: nothing is executed. Inputs, all repository files:

  RE-001 owners.tsv.gz         owner, class and rule for every #115 FDE function (Git LFS)
  RE-009 inventory.tsv         the 176 functions of the earlier mapped inventory
  registry.tsv (this packet)   the registry windows at those addresses (research/byte-windows.json
                               and its shards), pinned when written

Candidates are the inventory rows plus every function that RE-001 or the
pinned registry gives to storage. Each candidate gets one decision:

  proved      no dependency tag; registry component storage or none; RE-001
              class proved with owner component:storage
  lead        no dependency tag, and either a storage window with an RE-001
              class other than proved (RE-001 may still name the owner it read
              from an older registry), or no window and RE-001 owner
              component:storage with class lead
  conflict    a storage window whose RE-001 class is proved for another owner
  upstream    the registered window carries a dependency tag, or RE-001 names
              a sysroot or crate owner: not first-party storage code
  elsewhere   the registered window names another component, or RE-001 names
              another component and no storage window exists
  undecided   RE-001 has no owner and the registry has no window

A function is compared when the pinned registry holds a storage window with
the same start and end and no dependency tag.

Usage: inventory.py --write   (refreshes registry.tsv and inventory.tsv)
       inventory.py --check   (recomputes inventory.tsv from the pinned inputs)
       inventory.py --drift   (lists live registry rows that differ from registry.tsv)
       inventory.py --callees (direct call and jmp targets of the proved and lead functions
                               that are not candidates, classed by live registry, else RE-001)
"""
import argparse, collections, csv, gzip, io, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
OLD = ROOT / 'research/work-items/RE-009-node115-storage-mapped-inventory/inventory.tsv'
SHARDS = ROOT / 'research/byte-windows'
REG_FIELDS = ['start', 'end', 'component', 'dependency', 'id']
FIELDS = ['start', 'end', 'size', 'decision', 'compared', 'registry', 're001_class', 're001_owner',
          're001_rule', 'in_old_inventory']


def owners():
    raw = OWNERS.read_bytes()
    if raw.startswith(b'version https://git-lfs'):
        raise SystemExit('owners.tsv.gz is a Git LFS pointer: run git lfs pull')
    rows = csv.DictReader(io.StringIO(gzip.decompress(raw).decode()), delimiter='\t', strict=True)
    return {int(r['start_va'], 16): r for r in rows}


def old_inventory():
    rows = list(csv.reader(OLD.open(), delimiter='\t', strict=True))[1:]
    return {int(r[0], 16): int(r[1], 16) for r in rows}


def live_registry():
    out = {}
    for path in [ROOT / 'research/byte-windows.json'] + sorted(SHARDS.glob('*.json')):
        data = json.loads(path.read_text())
        for w in (data['windows'] if isinstance(data, dict) else data):
            if w.get('target') == 'node115':
                out[w['start']] = dict(start=w['start'], end=w['end'], component=w.get('component') or '',
                                       dependency=w.get('dependency') or '', id=w.get('id') or '')
    return out


def candidates(own, old, reg):
    picked = set(old)
    picked |= {a for a, r in own.items() if r['owner'] == 'component:storage'}
    picked |= {a for a, w in reg.items() if w['component'] == 'storage'}
    return sorted(picked)


def decide(a, own, reg):
    r = own.get(a) or {}
    w = reg.get(a)
    owner, cls = r.get('owner', ''), r.get('class', '')
    if w and w['dependency']:
        return 'upstream'
    if w and w['component'] != 'storage':
        return 'elsewhere'
    if w:
        if cls == 'proved' and owner != 'component:storage':
            return 'conflict'
        return 'proved' if cls == 'proved' else 'lead'
    if owner == 'component:storage':
        return 'proved' if cls == 'proved' else 'lead'
    if owner.startswith(('sysroot:', 'crate:', 'native:')):
        return 'upstream'
    if owner.startswith('component:'):
        return 'elsewhere'
    if w:
        return 'lead'
    return 'undecided'


def table(own, old, reg):
    rows = []
    for a in candidates(own, old, reg):
        r = own.get(a) or {}
        w = reg.get(a)
        end = int(r['end_va'], 16) if r else old[a]
        d = decide(a, own, reg)
        compared = bool(w and w['component'] == 'storage' and not w['dependency'] and w['end'] == end)
        regtxt = (w['component'] + ('/' + w['dependency'] if w['dependency'] else '')) if w else ''
        rows.append(dict(start=hex(a), end=hex(end), size=end - a, decision=d, compared=int(compared),
                         registry=regtxt, re001_class=r.get('class', ''), re001_owner=r.get('owner', ''),
                         re001_rule=r.get('rule', ''), in_old_inventory=int(a in old)))
    return rows


def render(rows, fields):
    buf = io.StringIO()
    out = csv.DictWriter(buf, fields, delimiter='\t', lineterminator='\n')
    out.writeheader()
    out.writerows(rows)
    return buf.getvalue()


def pinned():
    rows = csv.DictReader((HERE / 'registry.tsv').open(), delimiter='\t', strict=True)
    return {int(r['start'], 16): dict(r, start=int(r['start'], 16), end=int(r['end'], 16)) for r in rows}


def summary(rows):
    lines = []
    count, size, comp, csize = (collections.Counter() for _ in range(4))
    for r in rows:
        k = r['decision']
        count[k] += 1
        size[k] += r['size']
        comp[k] += r['compared']
        csize[k] += r['size'] * r['compared']
    lines.append('candidates %d functions %d B' % (len(rows), sum(r['size'] for r in rows)))
    for k in ['proved', 'lead', 'conflict', 'undecided', 'upstream', 'elsewhere']:
        lines.append('  %-9s %4d functions %7d B, compared %4d functions %7d B' % (k, count[k], size[k], comp[k], csize[k]))
    old = [r for r in rows if r['in_old_inventory']]
    lines.append('old mapped inventory %d functions %d B' % (len(old), sum(r['size'] for r in old)))
    by = collections.Counter()
    byb = collections.Counter()
    for r in old:
        k = r['decision']
        if k in ('upstream', 'elsewhere'):
            k += ' ' + (r['registry'] if r['registry'] and r['decision'] == 'elsewhere' else (r['registry'] or r['re001_owner']))
        by[k] += 1
        byb[k] += r['size']
    for k in sorted(by):
        lines.append('  %-40s %4d functions %7d B' % (k, by[k], byb[k]))
    new = [r for r in rows if not r['in_old_inventory'] and r['decision'] in ('proved', 'lead')]
    lines.append('first-party storage outside the old inventory %d functions %d B' % (len(new), sum(r['size'] for r in new)))
    return '\n'.join(lines) + '\n'


BINARY = ROOT / 'artifacts/node/115/hl-node'


def text_section():
    import struct
    data = BINARY.read_bytes()
    shoff, = struct.unpack_from('<Q', data, 0x28)
    num, = struct.unpack_from('<H', data, 0x3c)
    strndx, = struct.unpack_from('<H', data, 0x3e)
    secs = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * 64) for i in range(num)]
    names = secs[strndx]
    for sec in secs:
        name = data[names[4] + sec[0]:].split(b'\0', 1)[0]
        if name == b'.text':
            return data, sec[3], sec[4]
    raise SystemExit('no .text')


def callees(rows, own, live):
    import capstone
    data, vaddr, off = text_section()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cand = {int(r['start'], 16) for r in rows}
    callers = collections.defaultdict(set)
    for r in rows:
        if r['decision'] not in ('proved', 'lead'):
            continue
        a, b = int(r['start'], 16), int(r['end'], 16)
        for ins in md.disasm(data[off + a - vaddr:off + b - vaddr], a):
            if ins.mnemonic in ('call', 'jmp') and ins.op_str.startswith('0x'):
                t = int(ins.op_str, 16)
                if t in own and t not in cand and not a <= t < b:
                    callers[t].add(a)
    count, size = collections.Counter(), collections.Counter()
    open_rows = []
    for t in sorted(callers):
        w, o = live.get(t), own[t]
        if w:
            k = 'registered ' + w['component'] + ('/' + w['dependency'] if w['dependency'] else '')
        elif o['owner']:
            k = 'RE-001 ' + o['class'] + ' ' + o['owner']
        else:
            k = 'no window, no RE-001 owner'
            open_rows.append('%#x %s B, called from %s' % (t, o['size'], ' '.join(hex(c) for c in sorted(callers[t]))))
        count[k] += 1
        size[k] += int(o['size'])
    lines = ['callee targets outside the candidates %d functions %d B' % (len(callers), sum(size.values()))]
    lines += ['  %-55s %4d functions %7d B' % (k, count[k], size[k]) for k in sorted(count)]
    return '\n'.join(lines + open_rows) + '\n'


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--write', action='store_true')
    g.add_argument('--check', action='store_true')
    g.add_argument('--drift', action='store_true')
    g.add_argument('--callees', action='store_true')
    args = ap.parse_args()
    own, old = owners(), old_inventory()
    if args.write:
        live = live_registry()
        keys = candidates(own, old, live)
        reg = {a: live[a] for a in keys if a in live}
        (HERE / 'registry.tsv').write_text(render([dict(w, start=hex(w['start']), end=hex(w['end'])) for _, w in sorted(reg.items())], REG_FIELDS))
    reg = pinned()
    rows = table(own, old, reg)
    text = render(rows, FIELDS)
    if args.write:
        (HERE / 'inventory.tsv').write_text(text)
    elif args.check:
        if (HERE / 'inventory.tsv').read_text() != text:
            raise SystemExit('inventory.tsv does not recompute')
    if args.callees:
        sys.stdout.write(callees(rows, own, live_registry()))
        return
    if args.drift:
        live = live_registry()
        for a in candidates(own, old, live):
            p, l = reg.get(a), live.get(a)
            norm = lambda w: (w['end'], w['component'], w['dependency'], w['id']) if w else None
            if norm(p) != norm(l):
                print(hex(a), 'pinned', norm(p), 'live', norm(l))
        return
    sys.stdout.write(summary(rows))


if __name__ == '__main__':
    main()
