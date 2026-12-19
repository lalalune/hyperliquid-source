"""Separate the identical reader texts using their callers and field diagnostics."""
import bisect
import struct

import capstone

# Books reference, discriminator reference, direct call sites (outermost first).
SPOT = {
    0x194c500: (0x1851a30, 0x1853d9b, 0x1851a47, 0x17bd878, 0x267f5a6, 0x1b6938c, 0x1ba31a5, 0x27afea4),
    0x31a8300: (0x2fd8638, 0x2fda9c7, 0x2fd864f, 0x2f72e28, 0x38aa8e6, 0x325bcb3, 0x30d5575, 0x372a204),
    0x4a20980: (0x48292a0, 0x482b60b, 0x48292b7, 0x47a5658, 0x58ccca6, 0x4ad38b3, 0x48e7285, 0x597027f),
}
PERP = {
    0x1a31200: (0x19fd480, 0x19fdd7e, 0x19fd487, 0x17f8498, 0x2683956, 0x1adbd1c, 0x1b01da5, 0x2790074),
    0x3157750: (0x3073240, 0x3073b3e, 0x3073247, 0x2f4f698, 0x38a4696, 0x31f1813, 0x30d5d95, 0x3734724),
    0x4c02160: (0x4b0d1c0, 0x4b0dabe, 0x4b0d1c7, 0x4799348, 0x58ce0c6, 0x49c4923, 0x4944365, 0x597dd1f),
}

def relative(im, at):
    return at + 4 + struct.unpack('<i', im.body(at, at + 4))[0]

def verify(im):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (books, label, *sites) in sorted((SPOT | PERP).items()):
        ops = {}
        for site, child in zip(sites, sites[1:] + [a], strict=True):
            start = im.fde(site)
            end = im.fdes[bisect.bisect_left(im.starts, start)][1]
            for p, n, m, o in md.disasm_lite(im.body(start, end), start):
                ops[p] = (n, m, o)
            assert ops[site] == (5, 'call', hex(im.fde(child)))
        assert im.fde(books) == im.fde(label) == im.fde(sites[0])
        role = b'spot_books' if a in SPOT else b'struct PerpDex with 4 elements'
        for site, text in ((books, b'Books'), (label, role)):
            assert ops[site][:2] == (7, 'lea') and 'rip' in ops[site][2]
            dest = relative(im, site + 3)
            pos = im.relative.get(dest, dest) - im.rodata_va
            assert pos >= 0 and im.rodata[pos:pos + len(text)] == text
        if a in SPOT:
            slot = '0x220' if a == 0x31a8300 else '0x230'
            for at, mnem in ((sites[0]-37, 'cmp'), (sites[0]+56, 'movaps'), (label-14, 'cmp')):
                assert ops[at][1] == mnem and '[rsp + '+slot+']' in ops[at][2]
        print(hex(a), role.decode(), *map(hex, sites))
