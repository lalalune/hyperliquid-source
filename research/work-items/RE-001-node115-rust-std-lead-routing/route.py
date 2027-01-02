"""Caller routing of the uncompared sysroot:std leads of node 115 (issue 11390).

Reads only repository files: the node 115 binary, the function owner table and the
byte-window registry. Nothing is executed. Writes routes.tsv, or with --check compares
a fresh computation with the committed routes.tsv.
"""
import argparse, bisect, collections, glob, gzip, hashlib, json, struct, sys
import numpy as np
from pathlib import Path

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
LEADS = HERE / 'leads.tsv'
ROUTES = HERE / 'routes.tsv'
DEPTH = 4


def elf(data):
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    secs = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    names = secs[shstrndx][4]
    out = dict()
    for s in secs:
        n = data[names + s[0]:data.index(0, names + s[0])].decode()
        out[n] = s
    return out


def scan(data, secs):
    text = secs['.text']
    va, off, size = text[3], text[4], text[5]
    calls = collections.defaultdict(list)
    t = data[off:off + size]
    for op in (0xE8, 0xE9):
        i = t.find(bytes([op]))
        while i != -1 and i + 5 <= size:
            rel, = struct.unpack_from('<i', t, i + 1)
            calls[va + i + 5 + rel].append(va + i)
            i = t.find(bytes([op]), i + 1)
    slots = collections.Counter()
    slotaddr = collections.defaultdict(list)
    got = secs['.got']
    gotslots = collections.defaultdict(list)
    rela = secs['.rela.dyn']
    for j in range(rela[5] // 24):
        r_off, info, add = struct.unpack_from('<QQq', data, rela[4] + 24 * j)
        if info & 0xffffffff == 8:
            slots[add] += 1
            slotaddr[add].append(r_off)
            if got[3] <= r_off < got[3] + got[5]:
                gotslots[r_off].append(add)
    b = np.frombuffer(t, dtype=np.uint8).astype(np.int64)
    disp = b[2:-4] | (b[3:-3] << 8) | (b[4:-2] << 16) | (b[5:-1] << 24)
    disp = np.where(disp >= 2 ** 31, disp - 2 ** 32, disp)
    pos = np.arange(len(disp)) + 2
    dest = va + pos + 4 + disp
    hit = np.nonzero((dest >= got[3]) & (dest < got[3] + got[5]))[0]
    for k in hit:
        p = int(pos[k])
        if t[p - 2] == 0xFF and t[p - 1] in (0x15, 0x25):
            for fn in gotslots.get(int(dest[k]), []):
                calls[fn].append(va + p - 2)
    leas = collections.defaultdict(list)
    rex = (b[:-6] & 0xFB) == 0x48
    for k in np.nonzero(rex & (b[1:-5] == 0x8D) & ((b[2:-4] & 0xC7) == 0x05))[0]:
        p = int(k) + 3
        d, = struct.unpack_from('<i', t, p)
        leas[va + p + 4 + d].append(va + int(k))
    vrefs = collections.defaultdict(list)
    for fn, offs in slotaddr.items():
        for so in offs:
            for k in range(0, 9):
                if so - 8 * k in leas:
                    vrefs[fn] += [(so - 8 * k, site) for site in leas[so - 8 * k]]
                    break
    return calls, slots, vrefs


def load_rows():
    rows = [l.rstrip('\n').split('\t') for l in gzip.open(OWNERS, 'rt')][1:]
    return rows, [int(r[0], 16) for r in rows]


def registry():
    ws = []
    files = sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json')))
    for f in files:
        ws += json.load(open(f), object_pairs_hook=_strict_object_pairs_264_2334)['windows']
    ws += json.load(open(ROOT / 'research/byte-windows.json'), object_pairs_hook=_strict_object_pairs_264_2334).get('windows', [])
    ws = sorted((w['start'], w['end'], w['id'], w.get('component', ''), w.get('dependency', '')) for w in ws if w.get('target') == 'node115')
    return ws, [w[0] for w in ws]


def compute():
    data = BINARY.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit('wrong binary')
    secs = elf(data)
    calls, slots, vrefs = scan(data, secs)
    rows, starts = load_rows()
    ws, wst = registry()

    def row(x):
        i = bisect.bisect_right(starts, x) - 1
        return rows[i] if i >= 0 and x < int(rows[i][1], 16) else None

    def win(x):
        i = bisect.bisect_right(wst, x) - 1
        return ws[i] if i >= 0 and x < ws[i][1] else None

    def callers(x, via_vtable=False):
        out = []
        sites = calls.get(x, [])
        if via_vtable:
            sites = [site for _, site in vrefs.get(x, [])]
        for site in sites:
            r = row(site)
            if r and int(r[0], 16) != x and r not in out:
                out.append(r)
        return out

    def owner(r):
        if r[5] and not r[5].startswith('sysroot:'):
            return r[5]
        w = win(int(r[0], 16))
        if w and w[4] not in ('rust-std', 'rust-core', 'rust-alloc'):
            return 'window:' + w[3] + ('/' + w[4] if w[4] else '')
        return None

    lines = ['start\tbytes\tlead_rule\tdirect_callers\tslot_refs\troute\troute_basis']
    for L in [l.rstrip('\n').split('\t') for l in open(LEADS)][1:]:
        x = int(L[0], 16)
        direct = callers(x)
        vt = [] if direct else callers(x, via_vtable=True)
        found = collections.Counter()
        seen = set([x])
        frontier = direct or vt
        depth = 0
        while frontier and depth < DEPTH:
            depth += 1
            nxt = []
            for r in frontier:
                a = int(r[0], 16)
                if a in seen:
                    continue
                seen.add(a)
                o = owner(r)
                if o:
                    found[o] += 1
                else:
                    nxt += callers(a)
            frontier = nxt
        via = ' (via vtable %s referenced from %s)' % (','.join(sorted(set(hex(v) for v, _ in vrefs[x]))), ','.join(r[0] for r in vt)) if vt else ''
        if not direct and not vt:
            route, basis = 'unresolved', 'no direct caller' + ('; %d data slots' % slots[x] if slots[x] else '')
        elif len(found) == 1:
            route, basis = next(iter(found)), 'all %d owned callers within depth %d' % (sum(found.values()), DEPTH) + via
        elif found:
            route, basis = 'mixed', ';'.join('%s=%d' % kv for kv in sorted(found.items())) + via
        else:
            route, basis = 'sysroot', 'callers stay in std, core or alloc within depth %d' % DEPTH + via
        lines.append('\t'.join([L[0], L[1], L[2], str(len(direct)), str(slots[x]), route, basis]))
    return '\n'.join(lines) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--callers', nargs='*', help='print rel32 call/jmp sites and owner rows for these addresses')
    a = ap.parse_args()
    if a.callers:
        data = BINARY.read_bytes()
        calls, slots, vrefs = scan(data, elf(data))
        rows, starts = load_rows()
        for x in a.callers:
            v = int(x, 16)
            for site in calls.get(v, []):
                r = rows[bisect.bisect_right(starts, site) - 1]
                print(x, hex(site), 'in', r[0], r[2], r[5] or '-', r[6])
            print(x, 'data slots', slots[v])
            for vt, site in vrefs.get(v, []):
                r = rows[bisect.bisect_right(starts, site) - 1]
                print(x, 'vtable', hex(vt), 'lea at', hex(site), 'in', r[0], r[2], r[5] or '-', r[6])
        return
    text = compute()
    if a.check:
        old = [l.split('\t') for l in ROUTES.read_text().splitlines()]
        new = [l.split('\t') for l in text.splitlines()]
        if [r[:5] for r in old] != [r[:5] for r in new]:
            raise SystemExit('binary-derived columns of routes.tsv differ from a fresh computation')
        moved = sum(1 for a, b in zip(old, new) if a[5:] != b[5:])
        print('routes.tsv ok: %d leads, binary-derived columns equal, %d routes changed since commit' % (len(new) - 1, moved))
        return
    ROUTES.write_text(text)
    print(text, end='')


if __name__ == '__main__':
    main()
