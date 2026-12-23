"""Closure check for inventory.tsv: direct call and jmp targets of the vaults functions that the owners table
leaves without an owner (or marks unknown), and whether every caller of such a target is a vaults function.
A target called only from vaults functions would be a missing member. Reads the binary as data only."""
import csv, gzip, io, struct, sys, collections
from pathlib import Path
import numpy as np, capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
B = (ROOT / 'artifacts/node/115/hl-node').read_bytes()


def text_section():
    off, = struct.unpack_from('<Q', B, 40)
    es, n, si = struct.unpack_from('<HHH', B, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', B, off + i * es) for i in range(n)]
    so = sh[si][4]
    for s in sh:
        if B[so + s[0]:B.index(b'\0', so + s[0])] == b'.text':
            return s[3], s[4], s[5]


def main():
    tva, toff, tsize = text_section()
    with gzip.open(ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz', 'rt') as f:
        fdes = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    starts = sorted(fdes)
    ends = {s: int(fdes[s]['end_va'], 16) for s in starts}
    inv = list(csv.DictReader(io.StringIO((HERE / 'inventory.tsv').read_text()), delimiter='\t'))
    universe = {int(r['start'], 16) for r in inv}
    vaults = {int(r['start'], 16) for r in inv if r['owner'] == 'vaults'}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    targets = collections.defaultdict(set)
    for s in sorted(vaults):
        code = B[toff + s - tva:toff + ends[s] - tva]
        for pc, n, m, o in cs.disasm_lite(code, s):
            if (m == 'call' or m.startswith('j')) and o.startswith('0x'):
                t = int(o, 16)
                if t in fdes and not (s <= t < ends[s]):
                    targets[t].add(s)
    open_ = sorted(t for t in targets if t not in universe and fdes[t]['owner'] in ('', 'unknown'))
    print(f'vaults functions {len(vaults)}; distinct outside call targets {len(targets)}; '
          f'without an owner in owners.tsv.gz {len(open_)}')
    tb = np.frombuffer(B, dtype=np.uint8, count=tsize, offset=toff)
    t_arr = np.array(open_, dtype=np.int64)
    callers = collections.defaultdict(set)
    if len(t_arr):
        for al in range(4):
            k = (len(tb) - al) // 4
            d = np.frombuffer(tb[al:al + 4 * k].tobytes(), dtype='<i4').astype(np.int64)
            va = tva + al + 4 * np.arange(k, dtype=np.int64)
            dst = va + 4 + d
            i = np.clip(np.searchsorted(t_arr, dst), 0, len(t_arr) - 1)
            hit = t_arr[i] == dst
            for p, t in zip(va[hit].tolist(), dst[hit].tolist()):
                j = np.searchsorted(starts, p, side='right') - 1
                if j >= 0 and p < ends[starts[j]]:
                    callers[t].add(starts[j])
    only = 0
    for t in open_:
        cl = callers[t] | targets[t]
        tag = 'ONLY-VAULTS' if cl <= vaults else 'shared'
        only += tag == 'ONLY-VAULTS'
        print(hex(t), fdes[t]['size'], tag, 'callers', len(cl), 'outside vaults', len(cl - vaults))
    print('targets reached only from vaults functions:', only)
    return 0


if __name__ == '__main__':
    sys.exit(main())
