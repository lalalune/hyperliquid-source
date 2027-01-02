"""Collect compiled functions and every object they refer to from the post-LTO objects.

Usage: extract.py OBJECT_GLOB OUT_DIR ADDRESS...   (run from the repository root)

Writes objects.bin (section bytes, relocation fields zero, exactly as rustc left
them) and objects.json. Nothing here reads a value out of the target except to
select which compiled functions to keep: those with the bytes of a listed
address outside relocation fields, plus all code and data they reach.
"""
import collections, glob, hashlib, json, struct, sys
import capstone
from link import Linker, place
from target import Target

DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
KIND = {1: 'abs64', 2: 'pc32', 4: 'pc32', 9: 'got', 41: 'got', 42: 'got', 10: 'abs32', 11: 'abs32', 19: 'tlsgd', 20: 'tlsld', 22: 'gottpoff', 23: 'tpoff32', 21: 'dtpoff32'}


class Object:
    def __init__(self, path):
        d = self.d = open(path, 'rb').read()
        so, = struct.unpack_from('<Q', d, 0x28)
        n, sx = struct.unpack_from('<HH', d, 0x3c)
        first = struct.unpack_from('<IIQQQQIIQQ', d, so)
        n = n or first[5]
        sx = first[6] if sx == 0xffff else sx
        self.S = [struct.unpack_from('<IIQQQQIIQQ', d, so + 64 * i) for i in range(n)]
        self.names = [self.string(self.S[sx][4], s[0]) for s in self.S]
        self.rela = {s[7]: s for s in self.S if s[1] == 4}
        idx = next(i for i, s in enumerate(self.S) if s[1] == 2)
        ext = next((s for s in self.S if s[1] == 18), None)
        sym, st = self.S[idx], self.S[self.S[idx][6]]
        self.syms = []
        for k in range(sym[5] // 24):
            nm, inf, _, sh, val, sz = struct.unpack_from('<IBBHQQ', d, sym[4] + 24 * k)
            if sh == 0xffff:
                sh, = struct.unpack_from('<I', d, ext[4] + 4 * k)
            self.syms.append((self.string(st[4], nm) if nm else '', inf & 15, inf >> 4, sh, val, sz))

    def string(self, base, off):
        return self.d[base + off:self.d.index(b'\0', base + off)].decode()

    def relocs(self, sh, lo, hi):
        q = self.rela.get(sh)
        for k in range(q[5] // 24 if q else 0):
            o, info, add = struct.unpack_from('<QQq', self.d, q[4] + 24 * k)
            if lo <= o < hi:
                yield o - lo, info & 0xffffffff, add, info >> 32


def trim(T, nodes, blob, addresses):
    """Keep what the verifier visits. A compiled callee whose body is not the one
    at its target address is dropped and its references become node -1."""
    L = Linker(T, nodes, blob)
    place(L, addresses)
    keep = {n for (n, base), good in L.memo.items() if good or not nodes[n]['code']}
    new, order = {}, sorted(keep)
    for n in order:
        new[n] = len(new)
    out, data = [], bytearray()
    for n in order:
        d = dict(nodes[n], offset=len(data))
        d['relocations'] = [r[:4] + [None if r[4] is None else new.get(r[4], -1), r[5], r[6]] for r in d['relocations']]
        data += blob[nodes[n]['offset']:][:d['size']]
        out.append(d)
    return out, bytes(data)


def main(pattern, out, addresses):
    T = Target()
    paths = sorted(p for p in sorted(glob.glob(pattern)) if 'no-opt' not in p)
    objs = [o for o in (Object(p) if open(p, 'rb').read(4) == b'\x7fELF' else None for p in paths) if o]
    globs = {}
    for i, o in enumerate(objs):
        for nm, ty, bind, sh, val, sz in o.syms:
            if bind and sh and sh < 0xff00 and nm:
                globs.setdefault(nm, (i, sh, val, sz, ty))
    nodes, blob, work, key = [], bytearray(), collections.deque(), {}

    def node(i, sh, lo, sz, nm, code):
        k = (i, sh, lo)
        if k not in key:
            key[k] = len(nodes)
            nodes.append({'name': nm, 'code': code, 'size': sz})
            work.append((key[k], i, sh, lo, sz))
        return key[k]

    def ref(i, si, add, kind, length=4):
        """(node or None, name, offset of the reference from the node start)."""
        o = objs[i]
        nm, ty, bind, sh, val, sz = o.syms[si]
        bias = length if kind in ('pc32', 'got') else 0
        if sh == 0:
            if nm not in globs:
                return None, nm, add + bias
            i, sh, val, sz, ty = globs[nm]
            o = objs[i]
        s = o.S[sh]
        if kind in ('tlsgd', 'tlsld', 'gottpoff', 'tpoff32', 'dtpoff32'):
            return None, nm or o.names[sh], add + bias
        at = val + add + bias
        if s[2] & 4:
            for n2, t2, b2, h2, v2, z2 in o.syms:
                if h2 == sh and t2 == 2 and v2 <= at < v2 + max(z2, 1):
                    return node(i, sh, v2, z2, n2, True), n2, at - v2
            return None, nm or o.names[sh], at
        if s[2] & 0x10 and s[9]:
            e = s[9]
            if s[2] & 0x20:
                end = o.d.index(b'\0', s[4] + at) - s[4] + 1
                return node(i, sh, at, end - at, o.names[sh], False), o.names[sh], 0
            lo = at // e * e
            return node(i, sh, lo, e, o.names[sh], False), o.names[sh], at - lo
        if s[1] == 8:
            return None, nm or o.names[sh], at
        if ty != 3 and sz:
            return node(i, sh, val, sz, nm, False), nm, at - val
        return node(i, sh, 0, s[5], o.names[sh], False), o.names[sh], at

    want = {T.fde[a] - a: [] for a in addresses}
    for a in addresses:
        want[T.fde[a] - a].append(a)
    for i, o in enumerate(objs):
        for nm, ty, bind, sh, val, sz in o.syms:
            if ty != 2 or sh == 0 or sh >= 0xff00 or sz not in want:
                continue
            b = bytearray(o.d[o.S[sh][4] + val:][:sz])
            f = [(r[0], 8 if KIND[r[1]] == 'abs64' else 4) for r in o.relocs(sh, val, val + sz)]
            if any(T.masked(a, sz, f) == bytes(b) for a in want[sz]):
                node(i, sh, val, sz, nm, True)
    while work:
        k, i, sh, lo, sz = work.popleft()
        o = objs[i]
        body = o.d[o.S[sh][4] + lo:][:sz]
        rr = []
        # A rip-relative field is not always the last four bytes of its instruction
        # (shufpd xmm, [rip+X], imm8). Take the distance from the field to the end of
        # the instruction from a decoder, and store the inner offset so that the
        # linker field + 4 rule still lands on the referenced byte. GOT fields keep
        # the four-byte rule of the linker.
        ends = {}
        if nodes[k]['code']:
            for ins in DECODER.disasm(bytes(body), 0):
                for q in range(ins.address, ins.address + ins.size):
                    ends[q] = ins.address + ins.size
        for off, ty, add, si in o.relocs(sh, lo, lo + sz):
            kind = KIND[ty]
            length = ends.get(off, off + 4) - off if kind == 'pc32' else 4
            n, nm, at = ref(i, si, add, kind, length)
            if kind == 'pc32':
                at += 4 - length
            rr.append([off, KIND[ty], add, nm, n, at, ty])
        nodes[k].update(offset=len(blob), sha256=hashlib.sha256(body).hexdigest(), relocations=rr)
        blob += body
    nodes, blob = trim(T, nodes, bytes(blob), addresses)
    open(out + '/objects.bin', 'wb').write(blob)
    with open(out + '/objects.json', 'w') as f:
        f.write('[\n' + ',\n'.join(json.dumps(n, separators=(',', ':')) for n in nodes) + '\n]\n')
    print('objects', len(objs), 'nodes', len(nodes), 'code', sum(n['code'] for n in nodes), 'bytes', len(blob))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], [int(a, 16) for a in sys.argv[3:]])
