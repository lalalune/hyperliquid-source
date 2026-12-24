"""Owner evidence for the uncompared functions left on the vendored-crates lead list of node 115 (Refs 11389).

Input: remaining.tsv (start, end, bytes; part-todo.py output at the commit that added it).
For each function: crate panic Locations (z_vendor), first-party Locations (l1/, base/, node/),
direct callers (E8/E9 rel32 into the start) with the component of the registered window or owners.tsv
row that holds each call site, and data references (R_X86_64_RELATIVE addends and RIP-relative LEA
equal to the start). Reads only artifacts/node/115/hl-node, the registry shards and owners.tsv.gz.
Writes owners.tsv; --check compares instead of writing.
"""
import bisect, collections, glob, gzip, json, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
import capstone

raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
secs = sections(raw)
rel = {}
for s in secs:
    if s['name'] == '.rela.dyn':
        b = raw[s['offset']:s['offset'] + s['size']]
        for i in range(0, len(b), 24):
            off, info, add = struct.unpack_from('<QQq', b, i)
            if info & 0xffffffff == 8:
                rel[off] = add
addend_refs = collections.Counter(rel.values())

def rd(va, n):
    for s in secs:
        if s['type'] != 8 and s['address'] and s['address'] <= va < s['address'] + s['size']:
            o = s['offset'] + va - s['address']
            return raw[o:o + n]
    return None

FP = ('l1/', 'base/', 'node/')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def locations(a, n):
    out = set()
    for ins in md.disasm(rd(a, n), a):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                b = rd(t, 24)
                if not b:
                    continue
                p, l, line, col = struct.unpack('<QQII', b)
                p = rel.get(t, p)
                if 4 < l < 300 and 0 < line < 100000:
                    sb = rd(p, l)
                    if sb and all(32 <= c < 127 for c in sb):
                        s = sb.decode()
                        if '/z_vendor/' in s:
                            out.add(('crate', s.split('/z_vendor/')[-1].split('/')[0]))
                        elif s.startswith(FP):
                            out.add(('fp', s))
                        elif '/rustc/' in s or s.startswith('library/'):
                            out.add(('std', 'std'))
    return out

def owner_index():
    ws = []
    for f in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.load(open(f)).get('windows', []):
            if w.get('target', 'node115') == 'node115' and isinstance(w.get('start'), int):
                c = w.get('component') or '?'
                if w.get('dependency'):
                    c += '/' + w['dependency']
                ws.append((w['start'], w['end'], c))
    rows = [l.rstrip('\n').split('\t') for l in
            gzip.open(ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz', 'rt')][1:]
    fn = sorted((int(r[0], 16), int(r[1], 16), r[5] or 'unknown') for r in rows)
    ws.sort()
    return ws, [w[0] for w in ws], fn, [f[0] for f in fn]

def site_owner(a, idx):
    ws, wst, fn, fst = idx
    j = bisect.bisect_right(wst, a) - 1
    if j >= 0 and ws[j][0] <= a < ws[j][1]:
        return ws[j][2]
    j = bisect.bisect_right(fst, a) - 1
    if j >= 0 and fn[j][0] <= a < fn[j][1]:
        return 'uncompared:' + fn[j][2]
    return 'none'

def main():
    todo = [(int(r[0], 16), int(r[1], 16)) for r in
            (l.split('\t') for l in (HERE / 'remaining.tsv').read_text().splitlines()) if r[0].startswith('0x')]
    starts = {a for a, _ in todo}
    (text,) = [s for s in secs if s['name'] == '.text']
    tx = raw[text['offset']:text['offset'] + text['size']]
    base = text['address']
    calls = collections.defaultdict(list)
    lea = collections.Counter()
    for i in range(len(tx) - 7):
        o = tx[i]
        if o in (0xE8, 0xE9):
            d = base + i + 5 + struct.unpack_from('<i', tx, i + 1)[0]
            if d in starts:
                calls[d].append(base + i)
        if o in (0x48, 0x4C) and tx[i + 1] == 0x8D and tx[i + 2] & 0xC7 == 0x05:
            d = base + i + 7 + struct.unpack_from('<i', tx, i + 3)[0]
            if d in starts:
                lea[d] += 1
    idx = owner_index()
    lines = ['start\tend\tbytes\tcrate_locations\tfirst_party_locations\tstd_location\tdirect_callers\tcaller_owners\tdata_refs\tlea_refs\tevidence_class']
    summ = collections.Counter()
    for a, e in todo:
        locs = locations(a, e - a)
        cr = sorted(v for k, v in locs if k == 'crate')
        fp = sorted(v for k, v in locs if k == 'fp')
        sd = 'yes' if ('std', 'std') in locs else ''
        co = collections.Counter(site_owner(s, idx) for s in calls[a])
        cos = ','.join('%s:%d' % kv for kv in sorted(co.items()))
        if fp and not cr:
            cls = 'first-party-location'
        elif cr and not fp:
            cls = 'crate-location'
        elif cr and fp:
            cls = 'mixed-location'
        elif co:
            cls = 'callers-only'
        elif addend_refs[a] or lea[a]:
            cls = 'address-taken-only'
        else:
            cls = 'no-evidence'
        summ[cls, 'n'] += 1
        summ[cls, 'b'] += e - a
        lines.append('\t'.join([hex(a), hex(e), str(e - a), ','.join(cr) or '-', ','.join(fp) or '-', sd or '-',
                                 str(len(calls[a])), cos or '-', str(addend_refs[a]), str(lea[a]), cls]))
    out = '\n'.join(lines) + '\n'
    p = HERE / 'owners.tsv'
    if '--check' in sys.argv:
        strip = lambda t: [l.split('\t')[:7] + l.split('\t')[8:] for l in t.splitlines()]
        same = strip(p.read_text()) == strip(out)
        print('owners.tsv reproduces (caller_owners column is registry-dependent and not compared)' if same else 'owners.tsv differs')
        if not same:
            sys.exit(1)
    else:
        p.write_text(out)
    for cls in sorted({k[0] for k in summ}):
        print(cls, summ[cls, 'n'], 'functions', summ[cls, 'b'], 'bytes')
    print('total', len(todo), 'functions', sum(e - a for a, e in todo), 'bytes')

if __name__ == '__main__':
    main()
