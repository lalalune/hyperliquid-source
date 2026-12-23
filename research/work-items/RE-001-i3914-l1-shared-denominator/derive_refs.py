#!/usr/bin/env python3
"""Reverse derive-string cross-check for the l1-shared inventory (issue 3914).

For every type that type-owners.tsv gives to component:l1-shared, find the serde derive
expecting strings ("struct T", "tuple struct T", "enum T", ...) in the #115 image, the
.rela.dyn slots that point at them, and every rip-relative operand in .text that addresses a
string or a slot. A hit counts only if an instruction of the containing function (owner table
extent, linear disassembly) carries that displacement. Output: one row per function.
Run from the repository root: python3 <this file> [--write]
"""
import bisect, csv, glob, gzip, json, os, re, sys
import numpy as np
import capstone
from elftools.elf.elffile import ELFFile

HERE = os.path.dirname(os.path.abspath(__file__))
B = 'artifacts/node/115/hl-node'
OWN = 'research/work-items/RE-001-node115-function-owners/'
KINDS = [b'struct ', b'tuple struct ', b'enum ', b'struct variant ', b'unit struct ']


def main():
    data = open(B, 'rb').read()
    e = ELFFile(open(B, 'rb'))
    segs = [(s['p_vaddr'], s['p_offset'], s['p_filesz']) for s in e.iter_segments() if s['p_type'] == 'PT_LOAD']
    own = {r['type']: r['owner'] for r in csv.DictReader(open(OWN + 'type-owners.tsv'), delimiter='\t')}
    types = sorted(t for t, o in own.items() if o == 'component:l1-shared')
    strs = {}
    for t in types:
        for k in KINDS:
            for m in re.finditer(re.escape(k + t.encode()) + rb'(?![A-Za-z0-9_])', data):
                for v, o, sz in segs:
                    if o <= m.start() < o + sz:
                        strs[v + m.start() - o] = t
    targets = dict(strs)
    rd = e.get_section_by_name('.rela.dyn')
    raw = np.frombuffer(data[rd['sh_offset']:rd['sh_offset'] + rd['sh_size']], dtype=np.int64).reshape(-1, 3)
    for ro, _ri, ra in raw[np.isin(raw[:, 2], np.array(sorted(strs), dtype=np.int64))]:
        targets[int(ro)] = strs[int(ra)]
    tx = e.get_section_by_name('.text')
    tva, to = tx['sh_addr'], tx['sh_offset']
    tb = np.frombuffer(data[to:to + tx['sh_size']], dtype=np.uint8).astype(np.int64)
    n = len(tb) - 4
    d = tb[:n] | (tb[1:n + 1] << 8) | (tb[2:n + 2] << 16) | (tb[3:n + 3] << 24)
    d = np.where(d >= 2 ** 31, d - 2 ** 32, d)
    tgt = tva + np.arange(n, dtype=np.int64) + 4 + d
    hits = np.nonzero(np.isin(tgt, np.array(sorted(targets), dtype=np.int64)))[0]
    rows = sorted(csv.DictReader(gzip.open(OWN + 'owners.tsv.gz', 'rt'), delimiter='\t'), key=lambda r: int(r['start_va'], 16))
    st = [int(r['start_va'], 16) for r in rows]
    wins = []
    for p in sorted(glob.glob('research/byte-windows/*.json')):
        for w in json.load(open(p)).get('windows', []):
            if w.get('target') != 'node115':
                continue
            try:
                wins.append((int(str(w['start']), 0), int(str(w['end']), 0), w))
            except (KeyError, ValueError):
                pass
    wins.sort(key=lambda x: x[0])
    ws = [x[0] for x in wins]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    funcs = {}
    for h in hits:
        va = tva + int(h)
        i = bisect.bisect_right(st, va) - 1
        r = rows[i]
        fs, fe = int(r['start_va'], 16), int(r['end_va'], 16)
        if not fs <= va < fe:
            continue
        funcs.setdefault(fs, [r, fe, set()])[2].add((va, int(tgt[h])))
    out = []
    dropped = 0
    for fs, (r, fe, cand) in sorted(funcs.items()):
        body = data[to + fs - tva:to + fe - tva]
        found = set()
        for ins in md.disasm(body, fs):
            for va, t in cand:
                if ins.address < va < ins.address + ins.size and ins.address + ins.size + int.from_bytes(data[to + va - tva:to + va - tva + 4], 'little', signed=True) == t and 'rip' in ins.op_str:
                    found.add(targets[t])
        if not found:
            dropped += 1
            continue
        j = bisect.bisect_right(ws, fs) - 1
        w = wins[j][2] if j >= 0 and wins[j][0] <= fs < wins[j][1] else {}
        out.append([hex(fs), str(fe - fs), r['class'], r['owner'], r['rule'], w.get('id', ''), w.get('component', ''), w.get('dependency', ''), ','.join(sorted(found))])
    head = ['start', 'size', 'owner_class', 'owner', 'rule', 'window', 'registered_component', 'dependency', 'derive_types']
    text = '\t'.join(head) + '\n' + ''.join('\t'.join(x) + '\n' for x in out)
    summary = {'l1_shared_types': len(types), 'derive_strings': len(strs), 'targets': len(targets), 'raw_hits': int(len(hits)), 'functions': len(out), 'dropped_not_an_operand': dropped,
               'outside_l1_shared': sum(1 for x in out if x[5] and x[6] != 'l1-shared'), 'unregistered': sum(1 for x in out if not x[5])}
    print(json.dumps(summary, indent=1))
    for x in out:
        if x[6] != 'l1-shared':
            print('\t'.join(x))
    if '--write' in sys.argv:
        open(os.path.join(HERE, 'derive_refs.tsv'), 'w').write(text)


if __name__ == '__main__':
    main()
