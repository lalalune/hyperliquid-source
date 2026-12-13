#!/usr/bin/env python3
"""Trace the three #115 amount wrappers to their validated staking and fee inputs."""
import json
from pathlib import Path
import struct
import sys

import capstone
from verify import ad, digest, read, require

HERE = Path(__file__).resolve().parent

# Each key is a complete unwind extent. Each listed site must be an instruction
# boundary in a linear decode from that entry. Keep the raw bytes in the export.
ROOTS = {
    0x2c060b0: (0x2c063a6, 0x2c063b0, 0x2c063b4, 0x2c063c1, 0x2c063c7, 0x2c063da, 0x2c064d7),
    0x2c68bb0: (0x2c68bc4, 0x2c68bf4, 0x2c68bfc, 0x2c68c3a, 0x2c68c44, 0x2c68c4e,
                0x2c68c55, 0x2c68c5a, 0x2c68c61, 0x2c68c69, 0x2c68c74, 0x2c68dbb),
    0x2c0b5a0: (0x2c0b8b5, 0x2c0b8b8, 0x2c0b8c5, 0x2c0b8cb, 0x2c0b8da, 0x2c0b8dd, 0x2c0b9ea),
    0x2c69b70: (0x2c69b86, 0x2c69ba0, 0x2c69bb8, 0x2c69bbd, 0x2c69bc2, 0x2c69bd5, 0x2c69be1,
                0x2c69c03, 0x2c69c0d, 0x2c69c10, 0x2c69c2a, 0x2c69c37, 0x2c69c39, 0x2c69c59,
                0x2c69c6f, 0x2c69c76, 0x2c69c7d, 0x2c69c82, 0x2c69c8b, 0x2c69c8e, 0x2c69c97,
                0x2c69ca1, 0x2c69ca3, 0x2c69ca6, 0x2c69cb4, 0x2c69cb8, 0x2c69cc3, 0x2c69cc7,
                0x2c69ccb, 0x2c69ce5, 0x2c69cea, 0x2c69cec),
    0x2b6e750: (0x2b6e75b, 0x2b6e776, 0x2b6e7f3, 0x2b6e7f7, 0x2b6e7fe, 0x2b6e804),
    0x446bdd0: (0x446be01, 0x446be86),
    0x447db40: (0x447db51, 0x447db5a, 0x447dbc3, 0x447dc07, 0x447dc0c, 0x447dd48, 0x447dd50,
                0x447dd57, 0x447dd5f, 0x447dd62, 0x447dd6d, 0x447df03, 0x447df12),
    0x4479590: (0x44795a1, 0x44795a6, 0x44795a9, 0x44795ac, 0x44795b2, 0x4479617, 0x447998a),
    0x2c16460: (0x2c1675b, 0x2c16768, 0x2c1677c, 0x2c16888, 0x2c1688e),
    0x2c697a0: (0x2c697b4, 0x2c697e0, 0x2c69800, 0x2c69805, 0x2c69863, 0x2c6986d, 0x2c698d8,
                0x2c698f5, 0x2c698fc, 0x2c69922, 0x2c6992c, 0x2c69a43, 0x2c69a4a, 0x2c69a9a, 0x2c69a9f),
    0x235a050: (0x235a070, 0x235a168),
    0x294ceb0: (0x294cf0b, 0x294cf34, 0x294cf39, 0x294cf4b, 0x294cf53, 0x294cf61, 0x294cf9b),
    0x3c3bbd0: (0x3c3bbde, 0x3c3bbe3, 0x3c3bd46, 0x3c3bd70, 0x3c3bd76, 0x3c3bd7e, 0x3c3bd83,
                0x3c3bd88, 0x3c3bd92, 0x3c3bd9c, 0x3c3bda0, 0x3c3bdaa, 0x3c3bea6, 0x3c3bf30),
    0x3c3bf50: (0x3c3bf66, 0x3c3c0ab, 0x3c3c0d5, 0x3c3c0db, 0x3c3c0ea, 0x3c3c0fa, 0x3c3c21b,
                0x3c3c21e, 0x3c3c228, 0x3c3c22b),
    0x4221a90: (0x4221c7c, 0x4221c81, 0x4221c83, 0x4221c85),
    0x434f410: (0x434f477, 0x434f47a, 0x434f54d, 0x434f550, 0x434f577),
    0x36cb770: (0x36cb7db, 0x36cb836, 0x36cb84a, 0x36cb898),
}
LINKS = {
    0x2c68cdc: (0x64e7e70, 0x3c34fd0), 0x2c68d79: (0x64e7e78, 0x3c3a0b0),
    0x2c68da5: (0x64e7e80, 0x46f40b0), 0x2c68e40: (0x64e7e88, 0x3d66200),
    0x2c69c53: (0x64e5078, 0x446bdd0), 0x2c69c91: (0x64e7170, 0x447db40),
    0x2c69ca9: (0x64e7918, 0x4479590), 0x446be39: (0x64e6d20, 0x3beb980),
    0x2c69aa2: (0x64e7ea0, 0x3c3bbd0), 0x3c3bd94: (0x64e7b50, 0x3c3bf50),
    0x3c3c0c9: (0x64e7980, 0x4221a90),
}


def trace():
    im = ad.load_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    slots = {va: value for va, kind, value in struct.iter_unpack(
        '<QQq', ad.part(im.blob, im.named['.rela.dyn'])) if kind == 8}
    rows = []
    found = set()
    for start, sites in ROOTS.items():
        begin, end = im.exact_fde(start)
        require(begin == start, 'entry')
        raw = read(im, start, end - start)
        ops = {i.address: i for i in md.disasm(raw, begin)}
        require(sum(i.size for i in ops.values()) == len(raw), 'decode')
        obs = []
        for site in sorted(set(sites) | (ops.keys() & LINKS.keys())):
            i = ops[site]
            row = dict(va=hex(site), file_offset=im.offset(site), raw=i.bytes.hex(),
                       operation=f'{i.mnemonic} {i.op_str}')
            if site in LINKS:
                slot, target = LINKS[site]
                require(i.bytes[:2] == b'\xff\x15' and i.size == 6, 'indirect call')
                require(site + 6 + struct.unpack('<i', i.bytes[2:])[0] == slot, 'slot')
                require(slots[slot] == target and im.exact_fde(target)[0] == target, 'callee')
                row.update(slot=hex(slot), callee=hex(target))
                found.add(site)
            obs.append(row)
        rows.append(dict(start=hex(begin), end=hex(end), size=len(raw),
                         sha256=digest(raw), instructions=len(ops), sites=obs))
    require(found == LINKS.keys(), 'missing edge')
    units = []
    for off in struct.unpack('<iiii', read(im, 0x602d1c, 16)):
        addr = 0x602d1c + off
        units.append(dict(va=hex(addr), prices=struct.unpack('<4Q', read(im, addr, 32))))
    return json.dumps(dict(sha256=ad.SHA256, units=units, fdes=rows), indent=2) + '\n'


if __name__ == '__main__':
    out = HERE / 'amounts.json'
    text = trace()
    if sys.argv[1:] == ['--write']:
        out.write_text(text)
    require(out.read_bytes() == text.encode(), 'amounts drift')
    print(f'{len(ROOTS)} complete extents, {len(LINKS)} linked calls, 16 category prices')
