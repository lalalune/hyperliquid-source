#!/usr/bin/env python3
"""Caller-backed function inventory for component assets in #115 (static analysis; run from the repository root).

Rows: every function that research/work-items/RE-001-node115-function-owners/owners.tsv.gz (Git LFS) gives to
component:assets, class proved or lead. For each lead row, callers are found by scanning .text for E8 rel32
whose target is the row start, and for FF 15 / FF 25 (call or jmp through a .got slot whose R_X86_64_RELATIVE value
is the row start); each candidate is confirmed by disassembling the containing function (from owners.tsv
extents) and finding a decoded call at that address. The callers' owners come from the same table.

Lead classes: lead-proved-assets-callers (every confirmed caller is a proved assets function), lead-assets-lead-callers
(every caller is owned by assets, at least one only as a lead), lead-mixed-callers, lead-other-callers (no caller owned
by assets), lead-no-direct-caller (no E8 call and no call or jmp through the GOT; reached through vtables, closures or
direct tail jumps, or inlined away).
Writes inventory.tsv next to this script and prints a summary. Registry state is read from the current checkout.
"""
import bisect, collections, csv, gzip, importlib.util, os, re, sys
sys.path.insert(0, 'tools')
import byte_progress
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
HERE = 'research/work-items/RE-004-node115-assets-identity-inventory'
spec = importlib.util.spec_from_file_location('fc', 'research/work-items/RE-004-i3908-qtys-finite-clamp-scale/build.py')
B = importlib.util.module_from_spec(spec); spec.loader.exec_module(B)
T = B.Target(); md = Cs(CS_ARCH_X86, CS_MODE_64)
OWN = 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
rows = list(csv.DictReader(gzip.open(OWN, 'rt'), delimiter='\t'))
fn = sorted((int(r['start_va'], 16), int(r['end_va'], 16), r['owner'] or 'unknown', r['class']) for r in rows)
starts = [f[0] for f in fn]
mine = [f for f in fn if f[2] == 'component:assets' and f[3] in ('proved', 'lead')]
want = {f[0] for f in mine if f[3] == 'lead'}
text = next(s for s in T.secs if s['name'] == '.text')
blob = T.blob[text['offset']:text['offset'] + text['size']]; base = text['address']
cand = collections.defaultdict(list)
for m in re.finditer(b'\xe8', blob):
    o = m.start()
    if o + 5 > len(blob): break
    t = (base + o + 5 + int.from_bytes(blob[o + 1:o + 5], 'little', signed=True)) & 0xffffffffffffffff
    if t in want: cand[t].append(base + o)
got = next(x for x in T.secs if x['name'] == '.got')
gotmap = {o: v for o, v in T.rel.items() if isinstance(v, int) and got['address'] <= o < got['address'] + got['size'] and v in want}
for m in re.finditer(b'\xff[\x15\x25]', blob):
    o = m.start()
    if o + 6 > len(blob): break
    slot = base + o + 6 + int.from_bytes(blob[o + 2:o + 6], 'little', signed=True)
    if slot in gotmap: cand[gotmap[slot]].append(base + o)
def container(a):
    i = bisect.bisect_right(starts, a) - 1
    return fn[i] if i >= 0 and fn[i][0] <= a < fn[i][1] else None
dis = {}
def calls_in(f):
    if f[0] not in dis:
        dis[f[0]] = {i.address for i in md.disasm(T.at(f[0], f[1] - f[0]), f[0])
                     if i.mnemonic == 'call' or (i.mnemonic == 'jmp' and 'rip' in i.op_str)}
    return dis[f[0]]
W = sorted((w['start'], w['end'], w['component'], w.get('dependency') or '') for w in byte_progress.load_registry('.')['windows'] if w['target'] == 'node115')
WS = {(w[0], w[1]): w for w in W}
out = []; summ = collections.Counter(); sb = collections.Counter(); fake = 0
for s, e, own, cl in mine:
    w = WS.get((s, e)); reg = ('%s%s' % (w[2], '/' + w[3] if w[3] else '')) if w else '-'
    callers = []
    if cl == 'lead':
        for a in cand.get(s, []):
            c = container(a)
            if c and a in calls_in(c): callers.append(c)
            else: fake += 1
        owners = {c[2] for c in callers}
        if not callers: k = 'lead-no-direct-caller'
        elif owners == {'component:assets'}:
            k = 'lead-proved-assets-callers' if {c[3] for c in callers} == {'proved'} else 'lead-assets-lead-callers'
        elif 'component:assets' in owners: k = 'lead-mixed-callers'
        else: k = 'lead-other-callers'
    else:
        k = 'proved'
    st = 'registered' if w else 'open'
    summ[(k, st)] += 1; sb[(k, st)] += e - s
    cs = ','.join(sorted({'%x:%s' % (c[0], c[2].split(':')[-1]) for c in callers})[:8])
    out.append('%x\t%x\t%d\t%s\t%s\t%s\t%d\t%s' % (s, e, e - s, k, st, reg, len(callers), cs))
with open(os.path.join(HERE, 'inventory.tsv'), 'w') as f:
    f.write('start\tend\tsize\tclass\tstate\tregistered_as\tdirect_callers\tcallers(first 8)\n'); f.write('\n'.join(out) + '\n')
print('rows', len(mine), 'bytes', sum(f[1] - f[0] for f in mine))
print('call candidates (E8 and GOT) not confirmed by disassembly:', fake)
for k in sorted(summ): print('%-24s %-10s %5d %9d' % (k[0], k[1], summ[k], sb[k]))
