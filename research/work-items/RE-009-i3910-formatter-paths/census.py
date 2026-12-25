"""Find near transfers, RIP-relative operands and dynamic pointers to selected VAs."""
from bisect import bisect_right
from collections import Counter
from struct import iter_unpack
try:
    import numpy as np
except ImportError:
    np = None
import capstone as cs
from flow import IMM, via_rip, require, end


def disp32(data, base, targets):
    # A displacement may have an immediate or control byte after it. Permit
    # every trailer length 0..8. The low-bit filter is only an accelerator.
    probe = {t - n for t in targets for n in range(9)}
    if np is None:
        # Four alignments enumerate the same starts without NumPy.
        for shift in range(4):
            n = (len(data) - shift) // 4
            block = data[shift:shift + n * 4]
            for k, (delta,) in enumerate(iter_unpack('<i', block)):
                pos = base + shift + 4*k
                value = pos + 4 + delta
                if value in probe:
                    yield pos, value
        return
    hit = np.zeros(1 << 20, dtype=np.bool_)
    mask = len(hit) - 1
    hit[[t & mask for t in probe]] = True
    for lo in range(0, len(data) - 3, 1 << 19):
        n = min(len(data) - 3 - lo, 1 << 19)
        words = np.ndarray((n,), '<i4', data, offset=lo, strides=(1,))
        values = words + np.arange(base + lo + 4, base + lo + 4 + n, dtype=np.int64)
        for j in np.flatnonzero(hit[values & mask]):
            value = int(values[j])
            if value in probe:
                yield base + lo + int(j), value


def scan(b, targets):
    """Index all file-backed SHF_EXECINSTR sections and both RELA sections."""
    image = b.image
    starts = sorted(image.fdes)
    syms = list(image._symtab('.dynsym', '.dynstr'))
    hits, slots, raw = [], [], []
    counters = Counter()
    for name, s in image.secs.items():
        data = memoryview(image.data)[s['offset']:s['offset'] + s['size']]
        base = s['address']
        if s['type'] == 4:
            for loc, info, add in iter_unpack('<QQq', data):
                kind, sym = info & 0xffffffff, info >> 32
                counters[f'{name}/type{kind}'] += 1
                require(kind in (1, 6, 7, 8, 18), 'known relocation kind')
                value = syms[sym][2]
                if kind != 8 and (not value or kind == 18):
                    continue
                dst = add if kind == 8 else value + add
                if dst in targets:
                    slots.append((dst, loc, kind))
        if not s['flags'] & 4:
            continue
        counters[name] = len(data)
        for pos, value in disp32(data, base, targets):
            idx = bisect_right(starts, pos) - 1
            if idx < 0 or image.fdes[starts[idx]]['end'] < pos + 4:
                raw.append((pos, value))
                continue
            start = starts[idx]
            ins = next(i for i in b.decode(start) if end(i) > pos)
            if ins.disp_size == 4 and ins.address + ins.disp_offset == pos:
                dst = via_rip(ins)
            elif ins.imm_size == 4 and ins.address + ins.imm_offset == pos and (
                    ins.group(cs.CS_GRP_JUMP) or ins.group(cs.CS_GRP_CALL)):
                dst = ins.operands[0].imm if ins.operands[0].type == IMM else None
            else:
                continue
            if dst in targets:
                hits.append((dst, start, ins.address, ins.mnemonic))
        # Short direct transfers must be local to the destination.
        for dst in sorted(targets):
            if not base <= dst < base + len(data):
                continue
            k = bisect_right(starts, dst - 144) - 1
            for start in starts[max(k, 0):bisect_right(starts, dst + 128)]:
                for ins in b.decode(start):
                    if (ins.imm_size == 1 and ins.group(cs.CS_GRP_JUMP)
                            and ins.operands[0].type == IMM and ins.operands[0].imm == dst):
                        hits.append((dst, start, ins.address, ins.mnemonic))
    return sorted(hits), sorted(slots), sorted(raw), dict(counters)
