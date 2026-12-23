#!/usr/bin/env python3
"""Referent check for five assets rmp Serialize copies and one quantity-sum copy in #115 (static, run from repo root).

For each (source, copy) pair: list every call target and RIP-relative operand of both registered windows, compare the
field-name strings each loads (length from the immediate next to the lea; the bodies agree outside displacements, so
the immediate is the same in both), compare the contents of every core::panic::Location, and print the registry label
of each differing call target. Prints PASS lines only when strings and Locations agree.
"""
import importlib.util, re, struct, sys
sys.path.insert(0, 'tools')
import byte_progress
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
spec = importlib.util.spec_from_file_location('fc', 'research/work-items/RE-004-i3908-qtys-finite-clamp-scale/build.py')
B = importlib.util.module_from_spec(spec); spec.loader.exec_module(B)
T = B.Target(); md = Cs(CS_ARCH_X86, CS_MODE_64)
PATH = re.compile(rb'[A-Za-z0-9_./-]+[.]rs')
ALL = [w for w in byte_progress.load_registry('.')['windows'] if w['target'] == 'node115']
REG = {w['start']: w for w in ALL}
PAIRS = [(0x2925e40, 0x3c43780), (0x2d3b6c0, 0x44a5da0), (0x2d3b6c0, 0x537f8a0), (0x2923f90, 0x5a268c0),
         (0x2925e40, 0x5a27f30), (0x22f0280, 0x5afb3b0),
         (0x3d34b50, 0x5b68120), (0x3d37710, 0x5b683d0)]

def owner(a):
    h = [w for w in ALL if w['start'] <= a < w['end']]
    return (h[0]['label'][:90]) if h else 'unregistered'

def scan(s):
    ins = list(md.disasm(T.at(s, REG[s]['end'] - s), s)); calls, strs, locs = [], [], []
    for k, i in enumerate(ins):
        if i.mnemonic == 'call' and i.op_str.startswith('0x'):
            calls.append(int(i.op_str, 16)); continue
        m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
        if not m: continue
        d = i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
        p = T.rel.get(d)
        if isinstance(p, int) and PATH.match(T.at(p, 200)):
            ln, l, c = struct.unpack('<QII', T.at(d + 8, 16)); locs.append('%s:%d:%d' % (T.at(p, ln).decode(), l, c)); continue
        if i.mnemonic != 'lea': continue
        n = None
        for j in ins[max(0, k - 3):k + 4]:
            mm = re.match(r'(edx|ecx|esi|r8d), (0x[0-9a-f]+|[0-9]+)$', j.op_str) if j.mnemonic == 'mov' else None
            if mm: n = int(mm.group(2), 0); break
        if n and n < 80: strs.append(T.at(d, n).decode(errors='replace'))
    return calls, strs, locs

ok = True
for a, b in PAIRS:
    ca, sa, la = scan(a); cb, sb, lb = scan(b)
    print('== source %#x -> copy %#x (%s)' % (a, b, REG[b]['id']))
    print('  strings source', sa); print('  strings copy  ', sb)
    print('  locations source', la); print('  locations copy  ', lb)
    for x, y in zip(ca, cb):
        if x != y: print('  call %#x [%s] -> %#x [%s]' % (x, owner(x), y, owner(y)))
    good = sa == sb and la == lb and len(ca) == len(cb)
    ok &= good
    print('  PASS strings and locations equal' if good else '  FAIL')
CALLERS = {0x5b68120: 0x5aefeb0, 0x5b683d0: 0x5aefeb0}
for copy, writer in CALLERS.items():
    body = T.at(writer, REG[writer]['end'] - writer)
    sites = [writer + i for i in range(len(body) - 4) if body[i] == 0xe8
             and writer + i + 5 + struct.unpack_from('<i', body, i + 1)[0] == copy]
    print('caller %#x (%s) calls copy %#x at %s' % (writer, REG[writer]['label'][:60], copy, [hex(x) for x in sites]))
    ok &= bool(sites)
print('ALL PASS' if ok else 'SOME FAIL')
sys.exit(0 if ok else 1)
