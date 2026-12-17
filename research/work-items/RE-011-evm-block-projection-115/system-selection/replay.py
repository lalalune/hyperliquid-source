"""Offline #115 system transaction routing and serialization."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, capstone.__version__)
extents = {r["start"]: r["end"] for r in fde_extents(data)[1]}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rela = next(s for s in sections(data) if s["name"] == ".rela.dyn")
rows = data[rela["offset"]:rela["offset"] + rela["size"]]
slots = {a: v for a, k, v in struct.iter_unpack("<QQq", rows) if k == 8}
for va, expected in {
    0x602585: b"eth_getSystemTxsByBlockHash",
    0x6025a0: b"eth_getSystemTxsByBlockNumber",
    0x5f2613: b"result", 0x459f48: b"null", 0x5f1452: b"[", 0x5f1456: b"]",
}.items():
    assert read_va(data, va, len(expected)) == expected
    print(hex(va), expected)

for slot, dest in [(0x64507a0, 0x2dd5b70), (0x6450860, 0x2dd6230),
                   (0x6450be0, 0x2d0dfd0), (0x6450b20, 0x2d05000),
                   (0x6445730, 0x2a28300), (0x6445768, 0x2a288e0)]:
    assert slots[slot] == dest
    print(f"RELATIVE {slot:x} -> {dest:x}")

decoder.detail = True
for start, spans in {
    0x2a05f60: [(0x2a0644f, 0x2a06468), (0x2a06485, 0x2a0649e)],
    0x2d025c0: [(0x2d02628, 0x2d02634)],
    0x2d02940: [(0x2d029a8, 0x2d029b4)],
    0x2dd5b70: [(0x2dd5bfc, 0x2dd5c08)],
    0x2dd6230: [(0x2dd62bc, 0x2dd62c8)],
    0x2d0dfd0: [(0x2d0e226, 0x2d0e22b), (0x2d0e2d3, 0x2d0e302),
                (0x2d0e3b4, 0x2d0e3d4), (0x2d0e47d, 0x2d0e4fc)],
    0x2d05000: [(0x2d05209, 0x2d0520e), (0x2d05299, 0x2d052db),
                (0x2d05381, 0x2d053a4), (0x2d0544d, 0x2d054cc)],
    0x2a28300: [(0x2a28649, 0x2a286a8), (0x2a286d2, 0x2a28718),
                (0x2a28758, 0x2a287d0)],
    0x2a288e0: [(0x2a28ada, 0x2a28afe), (0x2a28b1f, 0x2a28b7c),
                (0x2a28ba3, 0x2a28bd7)],
    0x2a0b970: [(0x2a0b9f9, 0x2a0ba53), (0x2a0bae4, 0x2a0baea),
                (0x2a0bbdd, 0x2a0bbf7), (0x2a0bdc8, 0x2a0be28)],
    0x22d84e0: [(0x22d854a, 0x22d855c), (0x22d85ed, 0x22d866e+5)],
    0x260afa0: [(0x260b0a7, 0x260b0e2), (0x260b108, 0x260b145),
                (0x260b17e, 0x260b18f)],
    0x255bc60: [(0x255bc60, 0x255bd0e)],
}.items():
    end = extents[start]
    print(f"FDE {start:x}..{end:x}")
    code = list(decoder.disasm(read_va(data, start, end-start), start))
    for lo, hi in spans:
        selected = [i for i in code if lo <= i.address < hi]
        assert selected[0].address == lo, hex(lo)
        for i in selected:
            ref = f" -> {i.address+i.size+i.disp:x}" if "rip" in i.op_str else ""
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{ref}".rstrip())


def check(reader_call, marker, condition):
    assert reader_call[0] == 0xe8
    assert 0x2a0ba37 + struct.unpack("<i", reader_call[1:])[0] == 0x2a0bf50
    assert int.from_bytes(marker, "little") == 1 << 63
    assert condition == bytes.fromhex("7550")  # unequal takes vector path


parts = [read_va(data, a, n) for a, n in [(0x2a0ba32, 5), (0x2a0bbe5, 8), (0x260b12c, 2)]]
check(*parts)
for index, raw in enumerate(parts):
    changed = parts.copy()
    changed[index] = raw[:-1] + bytes([raw[-1] ^ 1])
    try:
        check(*changed)
    except AssertionError:
        print("rejected mutation", index)
    else:
        raise AssertionError("accepted mutation")
