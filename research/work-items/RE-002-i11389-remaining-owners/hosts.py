#!/usr/bin/env python3
"""Which code uses each revm instruction table of node 115, and where its SLOAD goes (Refs 11389).

For every table in optables.tsv: the single RIP-relative reference that loads it, the function that holds it
(extent from owners.tsv.gz), that function's direct callers, and the GOT slot and target that the table's SLOAD
handler calls. Static reading of the ELF only. --check compares with hosts.tsv.
"""
import bisect, csv, gzip, importlib.util, sys
from pathlib import Path
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ARGS = sys.argv[1:]
sys.argv = sys.argv[:1]
spec = importlib.util.spec_from_file_location('owners', HERE / 'owners.py')
ow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ow)


def main():
    t = [s for s in ow.secs if s['name'] == '.text'][0]
    b = np.frombuffer(ow.raw[t['offset']:t['offset'] + t['size']], dtype=np.uint8)
    n = len(b) - 4
    d = (b[:n].astype(np.int64) | (b[1:n + 1].astype(np.int64) << 8) | (b[2:n + 2].astype(np.int64) << 16)
         | (b[3:n + 3].astype(np.int64) << 24))
    d = np.where(d >= 2 ** 31, d - 2 ** 32, d)
    tgt = t['address'] + np.arange(n) + 4 + d
    rows = [l.rstrip('\n').split('\t') for l in
            gzip.open(ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz', 'rt')][1:]
    fn = sorted((int(r[0], 16), int(r[1], 16)) for r in rows)
    fs = [f[0] for f in fn]

    def fof(a):
        j = bisect.bisect_right(fs, a) - 1
        return fn[j] if j >= 0 and fn[j][0] <= a < fn[j][1] else None

    ops = list(csv.DictReader(open(HERE / 'optables.tsv'), delimiter='\t'))
    out = ['table\tloader_site\trun_function\tdirect_callers\tsload_handler\tsload_got\tsload_target\n']
    for table in sorted({r['table'] for r in ops}):
        tv = int(table, 16)
        sites = [t['address'] + i for i in np.nonzero(tgt == tv)[0]]
        site = ','.join(hex(s - 3) for s in sites)
        f = fof(sites[0]) if len(sites) == 1 else None
        callers = sorted({fof(t['address'] + i)[0] for i in np.nonzero(tgt == f[0])[0]
                          if b[i - 1] in (0xe8, 0xe9) and fof(t['address'] + i)}) if f else []
        sl = [r for r in ops if r['table'] == table and r['name'] == 'SLOAD'][0]['handler']
        h = fof(int(sl, 16))
        slots = set()
        for ins in ow.md.disasm(ow.rd(h[0], h[1] - h[0]), h[0]):
            if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == ow.capstone.x86.X86_OP_MEM \
                    and ins.operands[0].mem.base == ow.capstone.x86.X86_REG_RIP:
                slots.add(ins.address + ins.size + ins.operands[0].mem.disp)
        out.append('\t'.join([table, site, hex(f[0]) + ':' + str(f[1] - f[0]) if f else '?',
                                ','.join(hex(c) for c in callers), sl, ','.join(hex(s) for s in sorted(slots)),
                                ','.join(hex(ow.rel.get(s, 0)) for s in sorted(slots))]) + '\n')
    text = ''.join(out)
    if '--check' in ARGS:
        if (HERE / 'hosts.tsv').read_text() != text:
            sys.exit('hosts.tsv differs')
        print('hosts.tsv reproduces')
    else:
        (HERE / 'hosts.tsv').write_text(text)
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
