"""Caller- and data-backed function inventory of evm-rpc in node #115 (issue 3922).

Builds a whole-.text reference graph, finds the functions reachable only through
functions that name evm_rpc/src, and checks 14 registry owner corrections.
Static reads of the target only. See README.md for what each class proves.
"""
import argparse
import bisect
import collections
import hashlib
import json
import re
import struct
import sys
from multiprocessing import Pool, cpu_count
from pathlib import Path

import capstone

PKT = Path(__file__).resolve().parent
ROOT = PKT.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import fde_extents  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REGISTRATION = 0x17512c0
METHOD = b'eth_sendRawTransaction'
PARAMS = re.compile(rb'struct ParamsObject with \d+ elements?')
PAIR_DROPS = (0x14a81e0, 0x1537720, 0x15895e0, 0x17040a0, 0x1718b10, 0x1883da0, 0x1d9c750, 0x22ffec0)
READERS = {
    0x1e6e3c0: 'eth_getSystemTxsByBlockHash', 0x1e74760: 'eth_getTransactionByHash',
    0x1ec4460: 'eth_getBlockTransactionCountByHash', 0x1f16510: 'eth_getTransactionReceipt',
    0x1f1ee60: 'eth_getTransactionByBlockHashAndIndex', 0x1f4cb80: 'eth_getBlockByHash'}
CODE = b''


def scan(job):
    """Direct branches out of the function and every RIP-relative operand."""
    start, body = job
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    end, pos, out = start + len(body), 0, set()
    while pos < len(body):
        last = pos
        for address, size, name, ops in md.disasm_lite(body[pos:], start + pos):
            last = address - start + size
            if (name == 'call' or name[0] == 'j') and ops.startswith('0x'):
                to = int(ops, 16)
                if not start <= to < end:
                    out.add(to)
            at = ops.find('[rip ')
            if at >= 0:
                value = int(ops[at + 7:ops.index(']', at)], 0)
                out.add(address + size + (value if ops[at + 5] == '+' else -value))
        pos = last if last > pos else pos + 1
    return start, sorted(out)


class Graph:
    def __init__(self, data, workers=None):
        self.data = data
        secs = fde_extents.sections(data)
        self.sec = {s['name']: s for s in secs}
        _, fdes = fde_extents.eh_frame_records(data, secs)
        text = self.sec['.text']
        lo, hi = text['address'], text['address'] + text['size']
        self.end = {}
        for f in fdes:
            a, b = f['start'], f['end']
            if lo <= a < b <= hi:
                self.end[a] = b
        self.starts = sorted(self.end)
        jobs = [(a, self.read(a, self.end[a] - a)) for a in self.starts]
        with Pool(workers or min(8, cpu_count())) as pool:
            self.refs = dict(pool.imap_unordered(scan, jobs, chunksize=256))
        self.rel = {}
        rela = self.sec['.rela.dyn']
        for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            if info & 0xffffffff == 8:
                self.rel[slot] = addend
        self.build()

    def read(self, va, size):
        for s in self.sec.values():
            if s['address'] and s['address'] <= va < s['address'] + s['size'] and s['name'] not in ('.bss', '.tbss'):
                return self.data[s['offset'] + va - s['address']:][:size] if size > 4096 else \
                    self.data[s['offset'] + va - s['address']:s['offset'] + va - s['address'] + size]
        return b''

    def within(self, name, va):
        s = self.sec[name]
        return s['address'] <= va < s['address'] + s['size']

    def func(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 and va < self.end[self.starts[i]] else None

    def writable(self, va):
        return self.sec['.data.rel.ro']['address'] <= va < self.sec['.data']['address'] + self.sec['.data']['size']

    def obj(self, va):
        return self.cuts[bisect.bisect_right(self.cuts, va) - 1]

    def build(self):
        got = lambda v: self.within('.got', v)
        cuts = {self.sec[n]['address'] for n in ('.data.rel.ro', '.got', '.data')}
        cuts |= {a for a in self.rel.values() if self.writable(a)}
        cuts |= {t for r in self.refs.values() for t in r if self.writable(t) and not got(t)}
        self.cuts = sorted(cuts)
        self.edges = collections.defaultdict(set)
        for slot, to in self.rel.items():
            if self.writable(slot) and not got(slot):
                self.link(('d', self.obj(slot)), to)
        for start, refs in self.refs.items():
            for to in refs:
                self.link(('f', start), self.rel.get(to) if got(to) else to)
        self.into = collections.defaultdict(set)
        for a, outs in self.edges.items():
            for b in outs:
                self.into[b].add(a)

    def link(self, node, to):
        if to is None:
            return
        f = self.func(to)
        if f is not None:
            if node != ('f', f):
                self.edges[node].add(('f', f))
        elif self.writable(to):
            self.edges[node].add(('d', self.obj(to)))

    def reach(self, seeds, block=frozenset()):
        seen, stack = set(seeds), list(seeds)
        while stack:
            for n in self.edges.get(stack.pop(), ()):
                if n not in seen and n not in block:
                    seen.add(n)
                    stack.append(n)
        return seen

    def dominated(self, roots):
        roots = {('f', r) for r in roots}
        entry = {('f', s) for s in self.starts if not self.into.get(('f', s))}
        entry |= {('d', c) for c in self.cuts if not self.into.get(('d', c))}
        for name in ('.init_array', '.fini_array'):
            s = self.sec[name]
            entry |= {('f', self.rel[v]) for v in range(s['address'], s['address'] + s['size'], 8) if v in self.rel}
        outside = self.reach(entry - roots, roots)
        inside = self.reach(roots)
        return sorted(n for k, n in (inside - outside) | roots if k == 'f')

    def location(self, va):
        path = self.rel.get(va)
        if path is None or not self.within('.rodata', path):
            return None
        size, line, col = struct.unpack('<QII', self.read(va + 8, 16))
        text = self.read(path, size) if 3 < size < 300 else b''
        return (text.decode(), line, col) if text.endswith(b'.rs') and text.isascii() else None

    def sources(self, f):
        return {x[0] for x in map(self.location, self.refs[f]) if x}

    def strings(self, f):
        out = []
        for t in self.refs[f]:
            if self.within('.rodata', t):
                out.append(self.read(t, 64))
            elif t in self.rel and self.within('.rodata', self.rel[t]):
                out.append(self.read(self.rel[t], min(200, struct.unpack('<Q', self.read(t + 8, 8))[0])))
        return out

    def referrers(self, f):
        out, seen, stack = set(), set(), [('f', f)]
        while stack:
            for n in self.into.get(stack.pop(), ()):
                if n in seen:
                    continue
                seen.add(n)
                if n[0] == 'f':
                    out.add(n[1])
                else:
                    stack.append(n)
        return out - {f}


def crate(path):
    for mark in ('z_vendor/', 'z_forks/'):
        if mark in path:
            return mark[2:] + path.split(mark)[1].split('/')[0]
    if path.startswith('/rustc/') or '/library/' in path:
        return 'std'
    return path.split('/src/')[0].strip('/').split('/')[-1]


def roots_of(g):
    """Functions naming an evm_rpc/src file, plus the builder that loads the forwarder method name."""
    named = [f for f in g.starts if any(p.startswith('evm_rpc/src/') for p in g.sources(f))]
    if not any(s.startswith(METHOD) for s in g.strings(REGISTRATION)):
        raise ValueError('registration builder does not load the method name')
    return named


def classify(g, named, owned):
    core = set(named) | {REGISTRATION}
    rows = []
    for f in owned:
        src = sorted({crate(p) for p in g.sources(f)})
        other = [c for c in src if c not in ('evm_rpc', 'std')]
        ref = g.referrers(f)
        if f in core:
            kind = 'evm_rpc-source' if f != REGISTRATION else 'method-registration'
        elif any(PARAMS.match(s) for s in g.strings(f)):
            kind = 'params-object-visitor'
        elif other:
            kind = 'names-other-source'
        elif ref and ref <= core:
            kind = 'evm_rpc-referrers-only'
        else:
            kind = 'unattributed'
        rows.append((f, g.end[f], kind, ','.join(src) or '-', ' '.join(hex(r) for r in sorted(ref)[:4]), len(ref)))
    return rows


def render(rows):
    lines = ['start\tend\tbytes\tclass\tsource_crates\tfirst_referrers\treferrers']
    lines += ['%#x\t%#x\t%d\t%s\t%s\t%s\t%d' % (a, b, b - a, k, s, r, n) for a, b, k, s, r, n in rows]
    return '\n'.join(lines) + '\n'


def check_pair_drop(g, windows, start, body=None):
    """cmp byte [rdi],0x16 then the same Content drop twice and once as the tail jump."""
    body = body if body is not None else g.read(start, g.end[start] - start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = [(m, o) for _, _, m, o in md.disasm_lite(body, start)]
    if ('cmp', 'byte ptr [rdi], 0x16') not in ins:
        raise ValueError('%#x: no 0x16 niche test' % start)
    here = [int(o, 16) for m, o in ins if m in ('call', 'jmp') and o.startswith('0x')
            and g.func(int(o, 16)) not in (None, start)]
    if len(here) != 3 or len(set(here)) != 1:
        raise ValueError('%#x: callees %s' % (start, here))
    row = windows.get(here[0])
    if not row or 'drop_in_place$LT$serde_core..private..content..Content$GT$' not in row['label']:
        raise ValueError('%#x: callee %#x is not the Content drop' % (start, here[0]))
    return here[0]


def check_reader(g, start, named):
    if not any(PARAMS.match(s) for s in g.strings(start)):
        raise ValueError('%#x: no ParamsObject name' % start)
    up = g.referrers(start)
    polls = {p for w in up for p in g.referrers(w)}
    if len(up) != 1 or len(polls) != 1 or not polls <= set(named):
        raise ValueError('%#x: referrers %s' % (start, polls))
    return up.pop(), polls.pop()


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rewrite inventory.tsv')
    args = ap.parse_args()
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit('wrong target')
    g = Graph(data)
    windows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    named = roots_of(g)
    owned = g.dominated(named + [REGISTRATION])
    rows = classify(g, named, owned)
    print('graph: %d FDEs, %d cut points, %d edges' % (len(g.starts), len(g.cuts), sum(map(len, g.edges.values()))))
    print('evm_rpc/src functions: %d, %d B' % (len(named), sum(g.end[f] - f for f in named)))
    print('reachable only through them: %d functions, %d B' % (len(rows), sum(r[1] - r[0] for r in rows)))
    for kind in sorted({r[2] for r in rows}):
        part = [r for r in rows if r[2] == kind]
        print('  %-24s %5d %9d B' % (kind, len(part), sum(r[1] - r[0] for r in part)))
    inside = set(owned)
    print('Option<(Content, Content)> drops:')
    for s in PAIR_DROPS:
        print('  %#x calls Content drop %#x, %s' % (s, check_pair_drop(g, windows, s),
              'reachable only through evm_rpc' if s in inside else 'also reachable from outside evm_rpc'))
    print('ParamsObject readers:')
    for s in READERS:
        print('  %#x <- %#x <- request poll %#x %s' % ((s,) + check_reader(g, s, named) + (READERS[s],)))
    body = bytearray(g.read(PAIR_DROPS[0], 73))
    body[body.index(b'\x80\x3f\x16') + 2] = 0x15
    controls = [rejected(check_pair_drop, g, windows, PAIR_DROPS[0], bytes(body)),
                rejected(check_pair_drop, g, windows, 0x1703ad0),
                rejected(check_reader, g, 0x157ef70, named),
                len(g.dominated([REGISTRATION])) < len(owned)]
    if not all(controls):
        raise SystemExit('a control was accepted: %s' % controls)
    print('controls rejected: %d/%d' % (sum(controls), len(controls)))
    text = render(rows)
    if args.write:
        (PKT / 'inventory.tsv').write_text(text)
    elif (PKT / 'inventory.tsv').read_text() != text:
        raise SystemExit('inventory.tsv differs')
    print('inventory.tsv sha256 ' + hashlib.sha256(text.encode()).hexdigest())


if __name__ == '__main__':
    main()
