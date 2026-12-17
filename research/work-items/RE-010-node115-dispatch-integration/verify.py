"""Rebind the two class transfers and priority bid to the Linux #115 ELF."""
from pathlib import Path
import hashlib
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from action_wire_signing_digest_115 import load_image

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Caller, real FDE entry. The direct and central paths share these three bodies.
DIRECT = {
    0x2BDB109: 0x2C1B7D0, 0x2BDAFAA: 0x2C139B0, 0x2BDA973: 0x2C16020,
    0x2C1BB0D: 0x23989E0, 0x2C13CD8: 0x239D920, 0x2C16327: 0x285D2E0,
    0x2BDCA2A: 0x23989E0, 0x2BDC6E6: 0x239D920, 0x2BDBCD9: 0x285D2E0,
    0x2398A6D: 0x2C00D20, 0x2398ABC: 0x2A8A770, 0x239D95F: 0x2A8A770,
    0x2398B94: 0x2C037A0, 0x239D9BD: 0x2C037A0, 0x2C037E7: 0x2A82EA0,
    0x44C845E: 0x3D715E0, 0x3D715FA: 0x3DA8440, 0x3D71688: 0x3DA8440,
    0x44C8486: 0x44E55A0, 0x285D395: 0x167CCB0, 0x285D3C2: 0x2C32660,
    0x2C328EF: 0x28B5120, 0x28B51D2: 0x3BFA910,
}
INDIRECT = {
    0x2398A1E: (0x64E50C0, 0x44C83F0), 0x44C849C: (0x64E0B88, 0x150D640),
    0x44C851B: (0x64E4E60, 0x43099F0), 0x44C854E: (0x64E6468, 0x421E9D0),
    0x2C3271B: (0x64E6AC8, 0x3BE5790), 0x3BE57CB: (0x64DFFE8, 0x14C2C50),
    0x3BE580D: (0x64E0FC0, 0x162A290), 0x3BE5867: (0x64E1890, 0x63EFE40),
    0x2C328A7: (0x64E64A0, 0x3BF4FA0),
}
PINS = {
    0x23989F6: "488b5610", 0x23989FA: "4883fa65", 0x2398A00: "66c743105801",
    0x44C841A: "41b80b000000", 0x44C844A: "48c784246801000002000000",
    0x3DA8447: "488b8780000000", 0x3DA8453: "4883f801", 0x3DA847E: "48ffc8",
    0x44C84B2: "66c703bb00", 0x44C84CA: "66c7034601", 0x44C8544: "ba02000000",
    0x44C8549: "b906000000", 0x2C00E46: "66b8eb00", 0x2398AC1: "0fb6403c",
    0x2398ADB: "66c743108501", 0x2398B81: "450fb64540",
    0x239D933: "48b8cccccccccccccc0c", 0x239D940: "733c", 0x239D964: "0fb6403c",
    0x239D976: "66c743108501", 0x239D97E: "66c743105401", 0x239D9AB: "450fb6442408",
    0x2C037B2: "80beac42000000", 0x2C037BB: "66c7030801", 0x2C037D4: "3401",
    0x285D2FE: "488b5e28", 0x285D319: "4420f7", 0x285D335: "48c7401801000000",
    0x285D363: "4883ff10", 0x2C3270F: "498d5760", 0x2C3273A: "498b542430",
    0x3BE57A5: "803e00", 0x14C2C5E: "488b4608", 0x14C2C62: "48f726",
    0x14C2CC4: "8dba3bf90a00", 0x14C2CDE: "4169ce40420f00", 0x162A403: "4869c980510100",
    0x3BE57F0: "66ba8d01", 0x3BE589D: "66bac400", 0x2C3274B: "66b88e01",
    0x2C32907: "66b88f01", 0x28B519B: "48c70001000000", 0x28B51A2: "4c896808",
    0x28B51C7: "b901000000", 0x28B51CF: "4531c9", 0x28B5314: "c6414001",
    0x28B531C: "894141",
}
DATA = {
    0x44C840B: (0x7D2E90, b"subaccount:"),
    0x3BE583D: (0x458D50, struct.pack("<d", 1e9)),
    0x3BE585F: (0x459A60, struct.pack("<d", 1000.0)),
    0x63EFE44: (0x4559C0, struct.pack("<Q", 1 << 63)),
    0x63EFE50: (0x450E60, struct.pack("<Q", 0x3fdfffffffffffff)),
}


def check(value, site):
    if not value:
        raise ValueError(hex(site))


def validate(insns, relative, data):
    for site, target in DIRECT.items():
        x = insns[site]
        check(x.mnemonic == "call" and x.bytes[0] == 0xe8 and x.operands[0].imm == target, site)
    for site, (slot, target) in INDIRECT.items():
        x = insns[site]
        check(x.bytes[:2] == b"\xff\x15" and site + x.size + x.disp == slot
              and relative.get(slot) == target, site)
    for site, expected in PINS.items():
        check(insns[site].bytes.hex() == expected, site)
    for site, (address, expected) in DATA.items():
        x = insns[site]
        check(site + x.size + x.disp == address and data[address] == expected, site)


def main():
    image = load_image(expected=SHA)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    sites = DIRECT.keys() | INDIRECT.keys() | PINS.keys() | DATA.keys()
    fdes = {image.fde(site) for site in sites}
    for callee in set(DIRECT.values()) | {v for _, v in INDIRECT.values()}:
        image.exact_fde(callee)
    print(HERE.name, SHA, "Capstone", capstone.__version__)
    insns = {}
    for start, end in sorted(fdes):
        offset = image.offset(start)
        body = image.blob[offset:offset + end - start]
        print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())
        for x in decoder.disasm(body, start):
            if x.address in sites:
                insns[x.address] = x
    check(insns.keys() == sites, min(sites - insns.keys(), default=0))
    data = {addr: image.blob[image.offset(addr):image.offset(addr) + len(expected)]
            for addr, expected in DATA.values()}
    rel = image.relative()
    validate(insns, rel, data)
    for addr, x in sorted(insns.items()):
        print(hex(addr), x.bytes.hex(), x.mnemonic, x.op_str)
    for site, changed in [
        (0x2398A6D, (insns | {0x2398A6D: insns[0x2398ABC]}, rel, data)),
        (0x3BE5867, (insns, rel | {0x64E1890: 0}, data)),
        (0x44C8549, (insns | {0x44C8549: insns[0x44C8544]}, rel, data)),
        (0x44C840B, (insns, rel, data | {0x7D2E90: b"subAccount:"})),
    ]:
        try:
            validate(*changed)
        except ValueError as error:
            check(str(error) == hex(site), site)
        else:
            raise ValueError("negative control accepted at " + hex(site))
    print(len(sites), "instruction sites,", len(fdes), "caller FDEs, 4 negative controls rejected")


if __name__ == "__main__":
    main()
