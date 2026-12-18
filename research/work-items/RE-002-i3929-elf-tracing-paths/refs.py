"""Find direct and GOT references ending with a RIP-relative disp32."""
from bisect import bisect_right
from collections import defaultdict
import struct

import capstone as cs
import numpy as np


def references(data, base, ends, destinations):
    starts = sorted(ends)
    ds = np.array(sorted(destinations), dtype=np.uint32)
    pending = defaultdict(dict)
    for j in range(0, len(data)-3, 2**20):
        n = min(len(data)-3-j, 2**20)
        # Test all four-byte endings before spending time decoding the FDE.
        vals = np.ndarray((n,), dtype='<u4', buffer=data, offset=j, strides=(1,))
        to = vals + np.arange(base+j+4, base+j+4+n, dtype=np.uint32)
        for i in np.flatnonzero(np.isin(to, ds, kind='table')):
            end = base+j+int(i)+4
            k = bisect_right(starts, end-4)
            if k and end <= ends[starts[k-1]]:
                pending[starts[k-1]][end] = int(to[i])
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    detail = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    detail.detail = True
    for start, candidates in sorted(pending.items()):
        raw = data[start-base:ends[start]-base]
        for ip, size, mnemonic, operands in md.disasm_lite(raw, start):
            end = ip+size
            if end > max(candidates):
                break
            if end not in candidates or 'rip' not in operands:
                continue
            code = raw[ip-start:end-start]
            ins, = detail.disasm(code, ip)
            if ins.disp_size != 4 or ins.disp_offset+4 != size:
                continue
            dest = candidates[end]
            assert dest == end+struct.unpack_from('<i', code, size-4)[0]
            assert any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                       and end+op.mem.disp == dest for op in ins.operands)
            yield start, ip, code, mnemonic, dest
