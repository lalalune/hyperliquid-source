# SPDX-License-Identifier: MIT
import sys
from pathlib import Path
from struct import pack
from hashlib import sha256
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'populated-refresh'))
import refresh as r
from compare import AllocationError

BASE = r.ROOT
X = r.X


def ring(img, n, capacity, head, leader, cutoff, changes=None, trace=False):
    fragment = r.fragment
    swaps = []

    def seed(mem, h, w, fill=None):
        pairs = []
        for rank in range(n):
            ptr = BASE+208*((head+rank)%capacity)
            mem.put_bytes(ptr,bytes(208))
            mem.put_bytes(ptr,rank.to_bytes(20,'big'))
            if fill:
                fill(rank,ptr+24)
            pairs.append((ptr,ptr+24))
        return pairs

    def run(m, start, stop):
        if start == r.COMPUTE:
            mem = m.memory
            mem.put_bytes(r.TABLE+0x1588,pack('<4Q',capacity,BASE,head,n))
            step = m.step
            def observe(ins):
                if ins.va == 0x2383344:
                    cursor = m.regs[X.RSP]+40
                    swaps.append(mem.read(cursor+24,8)-mem.read(cursor+16,8))
                return step(ins)
            m.step = observe
        fragment(m,start,stop)

    with patch.object(r,'seed',seed), patch.object(r,'fragment',run):
        result = r.trial(img,0,n,leader,cutoff,changes,trace)
    overflow = max(0,n+head-capacity)
    r.check(swaps,[208*overflow,0] if overflow else [0])
    return result


if __name__ == '__main__':
    img = r.target()
    r.bounds(img,[(r.COMPUTE,0x2a588ce),(0x2382fa0,0x2383651),
                  (r.e.BUILDER,r.e.BUILDER+582),(r.UPDATE,0x2a5c7e0),
                  (r.WRAPPER,0x29bbfe8),(0x2969340,0x29698c1)])
    rows = Path(sys.argv[1]).read_text().splitlines()
    r.check(len(rows),72)
    for n in (1,3,4,5,11,16):
        for cutoff in (0,max(1,n-1),n if n>1 else 2):
            for leader in (-1,0,1,2):
                expected = rows.pop(0)
                for cap,head in [(n+2,2),(n,n-1),(n+2,3 if n>1 else 1)]:
                    row = ring(img,n,cap,head,leader,cutoff,
                               trace=(n,cap,head,leader,cutoff)==(5,5,4,-1,0))
                    r.check(row,expected)
                    print('case',n,cap,head,leader,cutoff,row.split('| ')[1].split()[0],
                          sha256(row.encode()).hexdigest())
    for va,old,new in [(0x2382ff8,24,16),(0x2383374,24,16),(0x2383368,208,200),
                       (0x2383347,16,0),(0x23830e5,197,196)]:
        r.check(X.Machine(img).read_code(va,1),bytes([old]))
        try:
            ring(img,5,5,4,-1,0,{va:new})
        except AllocationError as exc:
            r.check(va,0x23830e5)
            r.check(exc.args,(0,2**64-5640))
            print("rejected",hex(va),old,new,"allocation",exc)
        except ValueError as exc:
            print('rejected',hex(va),old,new,exc)
        else:
            raise AssertionError('mutation passed')
