#!/usr/bin/env python3
"""Owner evidence for callees of the fees component that have no window, node #115. The node is read as data and never run.

owners.py --check      every fact in owners.json is read again from the ELF: extent, first-party Locations, complete list of
                       direct callers (call, jump, address and GOT references of every function), quoted instructions, twins
owners.py --controls   the same with one fact changed at a time; each change must be refused
"""
import copy, hashlib, json, re, struct, sys
from bisect import bisect_right
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'provenance/artifacts.json').exists())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FIRST = re.compile(rb'(?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/[\w/]+\.rs$')


class Node:
    def __init__(self):
        d = self.d = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if not (hashlib.sha256(d).hexdigest() == SHA):
            raise AssertionError('node digest')
        off, = struct.unpack_from('<Q', d, 40)
        n, x = struct.unpack_from('<HH', d, 60)
        rows = [struct.unpack_from('<IIQQQQIIQQ', d, off + 64 * i) for i in range(n)]
        name = lambda o: d[rows[x][4] + o:d.index(0, rows[x][4] + o)].decode()
        self.sec = {name(r[0]): (r[3], r[4], r[5]) for r in rows if r[1] != 8 and r[3]}
        a, o, z = self.sec['.rela.dyn']
        self.rel = {p: t for p, k, t in struct.iter_unpack('<QQq', d[o:o + z]) if k == 8}
        h, o, _ = self.sec['.eh_frame_hdr']
        n, = struct.unpack_from('<I', d, o + 8)
        t = struct.unpack_from('<%di' % (2 * n), d, o + 12)
        self.starts = [h + s for s in t[::2]]
        self.size = {h + s: struct.unpack('<I', self.read(h + f + 12, 4))[0] for s, f in zip(t[::2], t[1::2])}
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def inside(self, v, name):
        a, _, z = self.sec[name]
        return a <= v < a + z

    def read(self, v, n):
        for a, o, z in self.sec.values():
            if a <= v and v + n <= a + z:
                return self.d[o + v - a:o + v - a + n]
        raise ValueError(hex(v))

    def code(self, f):
        return self.md.disasm(self.read(f, self.size[f]), f)

    def refs(self, f):
        """Addresses the operands of function f reach, GOT slots followed."""
        for i in self.code(f):
            for o in i.operands:
                if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP:
                    v = i.address + i.size + o.mem.disp
                    yield self.rel.get(v, v) if self.inside(v, '.got') else v
                elif o.type == x86.X86_OP_IMM and i.group(capstone.CS_GRP_CALL) | i.group(capstone.CS_GRP_JUMP):
                    yield o.imm

    def locations(self, f):
        out = set()
        for v in self.refs(f):
            if self.inside(v, '.data.rel.ro') and v in self.rel:
                try:
                    n, line, col = struct.unpack('<QII', self.read(v + 8, 16))
                    text = self.read(self.rel[v], n) if n < 200 else b''
                except ValueError:
                    continue
                if FIRST.match(text):
                    out.add('%s:%d:%d' % (text.decode(), line, col))
        return sorted(out)

    def callers(self, wanted):
        """{address: functions with a reference to it}. Candidates come from every displacement in .text; decoding confirms them."""
        a, o, z = self.sec['.text']
        slots = {p: t for p, t in self.rel.items() if t in wanted and self.inside(p, '.got')}
        goal = {**{w: w for w in wanted}, **slots}
        import numpy
        maybe = set()
        text = numpy.frombuffer(self.d, dtype='u1', count=z, offset=o)
        for k in range(4):
            v = numpy.frombuffer(self.d, dtype='<i4', count=(z - k) // 4, offset=o + k).astype('i8')
            dest = v + a + k + 4 * numpy.arange(len(v), dtype='i8')
            for extra in (4, 5, 8):  # bytes from the field to the next instruction
                hit = numpy.nonzero(numpy.isin(dest + extra, list(goal)))[0]
                maybe |= {self.starts[bisect_right(self.starts, a + k + 4 * int(h)) - 1] for h in hit}
        del text
        out = {w: set() for w in wanted}
        for f in maybe:
            for v in self.refs(f):
                if v in out and v != f:
                    out[v].add(f)
        return out


def shape(node, f):
    """Mnemonics and operands of f without numbers: two layout copies of one source have the same."""
    return [re.sub(r'0x[0-9a-f]+|\b\d+\b', 'N', i.mnemonic + ' ' + i.op_str) for i in node.code(f)]


def check(node, rows, callers, shapes=True):
    for r in rows:
        a = int(r['address'], 16)
        bad = lambda what: ValueError('%s: %s' % (r['address'], what))
        if node.size.get(a) != r['bytes']:
            raise bad('extent')
        if node.locations(a) != r['locations']:
            raise bad('first-party Locations')
        if ['0x%x' % x for x in sorted(callers[a])] != r['callers']:
            raise bad('direct callers')
        for at, text in r['quoted']:
            i = next(node.md.disasm(node.read(int(at, 16), 15), int(at, 16)))
            f = node.starts[bisect_right(node.starts, i.address) - 1]
            if ' '.join((i.mnemonic, i.op_str)) != text or f + node.size[f] <= i.address:
                raise bad('instruction at ' + at)
        if shapes and r.get('twin'):
            same = shape(node, a) == shape(node, int(r['twin'], 16))
            if same != r['twin_same_shape']:
                raise bad('twin')


def controls(node, rows, callers):
    n = 0
    for k in range(len(rows)):
        for what in ('bytes', 'locations', 'callers', 'quoted', 'twin'):
            c = copy.deepcopy(rows)
            r = c[k]
            if what == 'bytes':
                r['bytes'] += 1
            elif what == 'locations':
                r['locations'].append('l1/src/fees/compute.rs:45:42')
            elif what == 'callers':
                r['callers'].pop()
            elif what == 'quoted' and r['quoted']:
                r['quoted'][0][1] += ' '
            elif what == 'twin' and r.get('twin'):
                r['twin_same_shape'] = not r['twin_same_shape']
            else:
                continue
            try:
                check(node, [r], callers)
            except ValueError:
                n += 1
            else:
                raise SystemExit('control accepted: %s %s' % (r['address'], what))
    print('controls rejected:', n)


def main():
    rows = json.loads((HERE / 'owners.json').read_text())['functions']
    node = Node()
    callers = node.callers({int(r['address'], 16) for r in rows})
    if '--facts' in sys.argv:  # what check() compares, for writing owners.json
        for r in rows:
            a = int(r['address'], 16)
            r.update(bytes=node.size[a], locations=node.locations(a), callers=['0x%x' % x for x in sorted(callers[a])])
            if r.get('twin'):
                r['twin_same_shape'] = shape(node, a) == shape(node, int(r['twin'], 16))
        (HERE / 'owners.json').write_text(json.dumps({'target_sha256': SHA, 'functions': rows}, indent=1) + '\n')
    check(node, rows, callers)
    for r in rows:
        print(r['address'], r['bytes'], 'bytes', len(r['callers']), 'callers', len(r['locations']), 'locations', len(r['quoted']), 'quoted ->', r['owner'], '(%s)' % r['strength'])
    print('checked', len(rows), 'functions', sum(r['bytes'] for r in rows), 'bytes')
    if '--controls' in sys.argv:
        controls(node, rows, callers)


if __name__ == '__main__':
    main()
