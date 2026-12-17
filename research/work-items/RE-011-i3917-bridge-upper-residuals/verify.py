"""RE-011 #3917. Check the upper mapped-inventory bracket leads against node 115."""
from bisect import bisect_right
import csv
from functools import lru_cache
import hashlib
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry, require
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INVENTORY = HERE.parent / "RE-011-node115-bridge-mapped-inventory/inventory.tsv"
DECISION = HERE.parent / "RE-011-i3917-bridge-deposit-decision/verify.py"

# Each chain starts at a caller FDE. Subsequent pairs are (instruction VA, callee FDE).
# Include both branches of the withdrawal serializer and both deposit sites.
PATHS = [
    (0x44D7210, 0x44D7765, 0x368ACD0, 0x368B33C, 0x43523D0),
    (0x44D6400, 0x44D65D7, 0x3F0E670),
    (0x44D6400, 0x44D660B, 0x3F0E670),
    (0x3D30D90, 0x3D310FD, 0x3D2F690, 0x3D2F6CC, 0x3684750, 0x3684960, 0x413AB50,
     0x413B04B, 0x367E9F0),
    (0x3C35FE0, 0x3C361A5, 0x3689390),
    (0x3691520, 0x3691E10, 0x3F0E380),
    (0x3691520, 0x3691F51, 0x3F0E460, 0x3F0E48E, 0x368EEB0, 0x368F558, 0x3686FC0),
    (0x368EEB0, 0x368F5EA, 0x3686FC0),
    (0x4482950, 0x4482BE6, 0x4353110),
    (0x421DC00, 0x421DD15, 0x44E6AF0),
    (0x5AFA1F0, 0x5AFA260, 0x4DE1D80),
    (0x5A722F0, 0x5A72347, 0x4DE2150),
    (0x54A9C70, 0x54B3E6B, 0x4DE1990),
    (0x5A7E540, 0x5A7F1E4, 0x4F28C80, 0x4F29497, 0x4FCCD50, 0x4FCCF02, 0x4DE2560),
    (0x54CA6B0, 0x54CA712, 0x36879A0),
    (0x54CAE80, 0x54CAEE2, 0x36879A0),
    (0x5B8B5A0, 0x5B8B5F9, 0x50EE500, 0x50EE574, 0x3688520),
    (0x5B94490, 0x5B944E9, 0x50EE500),
]
withdrawal = (0x44D27A0, 0x44D2924, 0x44F4A00, 0x44F4A5A, 0x3684520, 0x36845DF,
              0x4648AC0, 0x4648BC8, 0x4626710, 0x4626ADD, 0x3681D00)
hash_quorum = (0x3C13960, 0x3C1541A, 0x3D2F030, 0x3D2F06C, 0x4214480,
               0x421451E, 0x3685130, 0x368536F, 0x418A200)
l1 = (0x3C13960, 0x3C15192, 0x3D33750, 0x3D3378C, 0x3690EC0, 0x3691079, 0x417ED50)
PATHS += [
    withdrawal + (0x3681DAA, 0x3677450, 0x36775F6, 0x44D5F70),
    withdrawal + (0x3681DD5, 0x465B330, 0x465B444, 0x4623370, 0x462367D, 0x44D5F70),
    hash_quorum + (0x418A582, 0x367F100),
    hash_quorum + (0x418A70B, 0x367F830),
    l1 + (0x417F05F, 0x36908D0, 0x36909C7, 0x3684050, 0x3684283, 0x4136270,
          0x41364AB, 0x41BDC40, 0x41BDD78, 0x3681470),
    l1 + (0x417F0F4, 0x3690580, 0x369067F, 0x36855E0, 0x3685812, 0x414E5E0,
          0x414E75E, 0x41BDC40, 0x41BDD78, 0x3681470),
]
# (RIP-relative LEA, literal, address of mov edx, length)
KEYS = [
    (0x44F4A14, 0x7D0A13, 0x44F4A1B, b"withdrawal_signatures"),
    (0x44D5FC4, 0x7D057D, 0x44D5FCE, b"destination"),
    (0x44D604B, 0x7D16C8, 0x44D6055, b"usd"),
    (0x3D2F6A1, 0x7BA04A, 0x3D2F6A8, b"jvt"),
    (0x3D2F041, 0x459E98, 0x3D2F048, b"lhvt"),
    (0x421457D, 0x7C8667, 0x4214584, b"highest_quorum_height"),
    (0x3D33761, 0x7BA5DD, 0x3D33768, b"validator_l1_vote_tracker"),
    (0x3691DFC, 0x79D37C, 0x3691E0B, b"l1_vote_tracker"),
]


def edge(data, pc, dest, opcode):
    require(len(data) == 5 and data[0] == opcode and
            pc + 5 + struct.unpack_from("<i", data, 1)[0] == dest, f"edge {pc:#x}")


def main():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SHA, "artifact digest")
    print(HERE.name, SHA, "Capstone", capstone.__version__)
    _, fdes, _ = fde_extents(raw)
    bounds = {r["start"]: r["end"] for r in fdes if r["section"] == ".text"}
    starts = sorted(bounds)
    with INVENTORY.open() as stream:
        leads = {int(r["start_va"], 16): int(r["end_va"], 16)
                 for r in csv.DictReader(stream, delimiter="\t")
                 if r["in_bracketed"] == "1" and int(r["start_va"], 16) >= 0x3000000}
    require(len(leads) == 19 and sum(b-a for a,b in leads.items()) == 19967, "lead inventory")
    elf = ELFFile(BytesIO(raw))

    def read(va, length, name=".text"):
        section = elf.get_section_by_name(name)
        off = va - section["sh_addr"]
        require(0 <= off <= section["sh_size"] - length, name)
        index = section["sh_offset"] + off
        return raw[index:index+length]

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    @lru_cache(None)
    def instructions(start):
        size = bounds[start] - start
        return {a: (n, op) for a,n,op,_ in md.disasm_lite(read(start, size), start)}

    def owner(pc):
        start = starts[bisect_right(starts, pc) - 1]
        require(start >= 0x3000000 and pc in instructions(start), f"instruction {pc:#x}")
        return start

    edges = {}
    for path in PATHS:
        for start, pc, dest in zip(path[::2], path[1::2], path[2::2]):
            require(owner(pc) == start and dest in bounds, f"edge FDE {pc:#x}")
            op = 0xE9 if pc in (0x3D2F6CC, 0x3D2F06C, 0x3D3378C) else 0xE8
            require(instructions(start)[pc] == (5, "jmp" if op == 0xE9 else "call"), "opcode")
            edges[pc] = (start, dest, op)
    for pc, (start, dest, op) in sorted(edges.items()):
        code = read(pc, 5)
        edge(code, pc, dest, op)
        print(f"{start:#x}..{bounds[start]:#x} {pc:#x} {code.hex()} -> {dest:#x}")
        other = 0x44D5F70 if dest != 0x44D5F70 else 0x3F0E670
        try:
            edge(bytes([op]) + struct.pack("<i", other - pc - 5), pc, dest, op)
        except ValueError:
            continue
        raise AssertionError("redirect accepted")
    require(set(leads) <= {d for _, d, _ in edges.values()}, "unwitnessed residual")

    def lea(pc, target):
        start = owner(pc)
        require(instructions(start)[pc] == (7, "lea") and
                pc + 7 + struct.unpack("<i", read(pc+3, 4))[0] == target, "RIP-relative LEA")

    for pc, address, length_pc, key in KEYS:
        lea(pc, address)
        require(read(pc, 3) == b"\x48\x8d\x35" and owner(pc) == owner(length_pc)
                and read(length_pc, 5) == b"\xba" + struct.pack("<I", len(key))
                and read(address, len(key), ".rodata") == key, "key binding")
        print(f"{pc:#x} -> {address:#x} {len(key)} {key.decode()}")
    rel = {a: add for a,info,add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if info == 8}
    for pc, loc, name, line in [
        (0x3C36154, 0x6476878, b"l1/src/c_staking/jailing.rs", 199),
        (0x4482BDA, 0x648BD58, b"l1/src/clearinghouse/impl_first_dex.rs", 57),
    ]:
        lea(pc, loc)
        require(read(loc+8, 12, ".data.rel.ro") == struct.pack("<QI", len(name), line)
                and read(rel[loc], len(name), ".rodata") == name, "Location")
        print(f"{pc:#x} -> {loc:#x} {name.decode()}:{line}")
    require(read(0x368B341, 6) == bytes.fromhex("483d97080000") and
            read(0x368B347, 6) == bytes.fromhex("0f8794faffff"), "withdrawal count > 2199")

    wins = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    for start, end in leads.items():
        require(bounds[start] == end, "lead extent")
        hits = [w for w in wins if w["start"] < end and start < w["end"]]
        require(len(hits) <= 1 and all((w["start"], w["end"]) == (start, end) for w in hits),
                "overlap or partial registration")
        print(f"{start:#x}..{end:#x} {end-start} B", hits[0]["id"] if hits else "unregistered")
    print(len(edges), "decoded edges, redirects rejected for every site. 19 leads, 19967 B.", flush=True)
    subprocess.run([sys.executable, "-B", str(DECISION)], check=True)


if __name__ == "__main__":
    main()
