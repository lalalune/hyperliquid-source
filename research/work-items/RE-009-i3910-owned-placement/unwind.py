"""Place the two CIE formats, FDEs and cleanup tables from the Rust objects."""
import struct

from compiler import check, word
from locate import instructions


# For each group, the two disjoint frames in physical .eh_frame order.
# Consecutive rows in one group share both placement anchors.
NEIGHBORS = (
    (0x1696120, (0,), 0x1696730),
    (0x38b3040, (1,2), 0x38b3f90),
    (0x45244c0, (3,), 0x4524c20),
    (0x4e333d0, (4,), 0x4e34320),
    (0x57c3bc0, (5,6), 0x57c4620),
    (0x57c6110, (7,), 0x57c8f60),
    (0x1696730, (8,), 0x1696b10),
    (0x1560ab0, (9,), 0x1560ff0),
    (0x156f680, (10,), 0x15714a0),
    (0x1569720, (11,), 0x1569d30),
)


def align(n):
    return (n+3) & ~3


def uleb(data,pos):
    value = 0
    for n in range(5):
        b = data[pos]
        pos += 1
        value |= (b & 127) << (7*n)
        if b < 128:
            return value,pos
    raise ValueError('oversized LSDA field')


def call_sites(lsda,code):
    if not lsda:
        return []
    check(lsda[:2] in (b'\xff\xff',b'\xff\x9b'),'LSDA encoding')
    pos = 2
    if lsda[1] == 0x9b:
        distance,pos = uleb(lsda,pos)
        check(pos+distance <= len(lsda),'LSDA type table')
    check(lsda[pos] == 1, 'ULEB call sites')
    length,pos = uleb(lsda,pos+1)
    end = pos + length
    starts = {i.address for i in instructions(code,0)}
    out = []
    last = 0
    while pos < end:
        start,pos = uleb(lsda,pos)
        size,pos = uleb(lsda,pos)
        pad,pos = uleb(lsda,pos)
        action,pos = uleb(lsda,pos)
        check(start >= last and start in starts and start+size in starts | {len(code)}
              and pad in starts and (action == 0 or end+action <= len(lsda)), 'landing pad')
        out.append([start,size,pad,action])
        last = start+size
    check(pos == end and pos <= len(lsda), 'call site bounds')
    return out


def place_frames(img,code,rows,starts):
    out = {}
    for before,group,after in NEIGHBORS:
        check(before not in img.held and after not in img.held,'disjoint EH anchors')
        left,right = img.frames[before],img.frames[after]
        fde_va = left['fde']+4+word(img.read(left['fde'],4),0)
        cie_va = left['cie']
        check(cie_va == right['cie'], 'shared CIE')
        if group == (7,):
            # The following LSDA is not adjacent. The preceding Rust LSDA
            # has a trailing zero word at the type base.
            prev = left['lsda']
            hdr = img.read(prev,8)
            check(hdr[:2] == b'\xff\x9b', 'previous LSDA')
            distance,pos = uleb(hdr,2)
            check(img.read(prev+pos+distance,4) == bytes(4),'zero word at type base')
            lsda_va = prev + align(pos+distance+4)
        elif not rows[group[0]]['lsda']:
            lsda_va = 0
        else:
            lsda_va = right['lsda'] - sum(align(len(rows[i]['lsda'])//2) for i in group)
        for i in group:
            row = rows[i]
            raw = bytes.fromhex(row['text'])
            a = starts[i]
            cie,fde,lsda = (bytearray.fromhex(row[k]) for k in ('cie','fde','lsda'))
            check(word(fde,0)+4 == len(fde) and word(fde,12) == len(raw),'producer FDE')
            removed = 0
            if row['linked']:
                # Remove whole DW_CFA_nop words following the final
                # def_cfa_offset. Keep the remaining 4-byte alignment.
                end = len(fde.rstrip(bytes(1)))
                check(fde[end-3:end] in (b'\x0e\x80\x01',b'\x0e\x90\x01'),'linked CFI tail')
                removed = len(fde)-align(end)
                del fde[align(end):]
                struct.pack_into('<I',fde,0,len(fde)-4)
            struct.pack_into('<Ii',fde,4,fde_va+4-cie_va,a-fde_va-8)
            slot = None
            if lsda:
                check(cie[9:14] == b'zPLR\0' and cie[18] == 0x9b and
                      cie[23:25] == b'\x1b\x1b' and fde[16] == 4,'Rust EH')
                # Shared personality pointer of the disjoint CIE, verified
                # against the independently matched Rust sysroot function.
                field = cie_va+19
                slot = field+word(img.read(field,4),0)
                check(img.dynamic[slot] == code['personality'],'EH personality')
                struct.pack_into('<i',cie,19,slot-field)
                struct.pack_into('<i',fde,17,lsda_va-fde_va-17)
            else:
                check(cie[9:12] == b'zR\0' and fde[16] == 0 and not lsda_va,'no cleanup')
            out[a] = dict(anchors=[hex(before),hex(after)],cie=cie.hex(),fde=fde.hex(),
                          lsda=lsda.hex(),cie_va=cie_va,fde_va=fde_va,lsda_va=lsda_va,
                          personality_slot=slot,removed_nop_bytes=removed,
                          call_sites=call_sites(bytes(lsda),raw))
            fde_va += len(fde)
            lsda_va += align(len(lsda))
        check(fde_va == right['fde'],'packed FDE extent')
    return out
