"""Reconcile high-VA mapped leads with the registry and audit two unresolved edges."""
import csv
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = ROOT / "research/work-items/RE-008-node115-staking-mapped-inventory/inventory.tsv"
PACKETS = {"RE-008-i3928-stake-pretty-115", "RE-008-i3928-stake-writers-115"}


def audit_edges(elf, fdes):
    text = elf.get_section_by_name(".text")
    code = text.data()
    dynamic = {r["r_offset"]: r["r_addend"]
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
    # FF /2 calls via RIP-relative slots and LEAs of two candidate vtables.
    for owner, site, opcode, slot, member, expected in [
        (0x41F9720, 0x41F9822, b"\xff\x15", 0x64E8D10, 0, 0x4224130),
        (0x4224130, 0x4224150, b"\xff\x15", 0x64E8D08, 0, 0x4224B30),
        (0x422C320, 0x422C3C0, b"\xff\x15", 0x64E8D08, 0, 0x4224B30),
        (0x4DFF980, 0x4DFF9A1, b"\xff\x15", 0x64E8D08, 0, 0x4224B30),
        (0x5B2AA70, 0x5B2AAA5, b"\xff\x15", 0x64E8D08, 0, 0x4224B30),
        (0x4216900, 0x4216CB6, b"\x48\x8d\x15", 0x6482F58, 24, 0x4229370),
        (0x4217050, 0x4217406, b"\x48\x8d\x15", 0x6482DF8, 24, 0x4229370),
    ]:
        pos = site - text["sh_addr"]
        end = site + len(opcode) + 4
        require(owner <= site and end <= fdes[owner], "outside FDE")
        require(code[pos:pos+len(opcode)] == opcode, "opcode")
        require(end + struct.unpack_from("<i", code, pos+len(opcode))[0] == slot, "slot")
        require(dynamic[slot+member] == expected and expected in fdes, "destination")
        print(f"{owner:#x} site {site:#x} via {slot:#x}+{member} -> {expected:#x}")
    ro = elf.get_section_by_name(".rodata")
    start = 0x433B2A - ro["sh_addr"]
    literal = b"\x03u64\xc0\x0b for SzPriv\0"
    pos = 0x4229392 - text["sh_addr"]
    require(code[pos:pos+3] == b"\x48\x8d\x35" and
            0x4229399 + struct.unpack_from("<i", code, pos+3)[0] == 0x433B2A, "format reference")
    require(ro.data()[start:start+len(literal)] == literal, "format data")
    print("0x4229370 format data", hex(0x433B2A), literal)


def main():
    node = ROOT / "artifacts/node/115/hl-node"
    image = node.read_bytes()
    require(digest(image) == SHA, "artifact")
    print(SHA)
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    require(digest(TABLE.read_bytes()) ==
            "40c9d62883b793df502c581537c5bcfadef9fd3c6ad71e4175ce52ccbe4d3bbd", "inventory")
    with TABLE.open() as stream:
        leads = {(int(r["start_va"], 16), int(r["end_va"], 16))
                 for r in csv.DictReader(stream, delimiter="\t") if int(r["start_va"], 16) >= 0x4000000}
    index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    registered, writers = set(), set()
    for path in [None, *index["shards"]]:
        shard = json.loads((ROOT / path).read_bytes()) if path else index
        for row in shard["windows"]:
            if (row["target"] != "node115" or row["start"] < 0x4000000
                    or row.get("comparison_mode") == "extent-mismatch"):
                continue
            extent = (row["start"], row["end"])
            registered.add(extent)
            if Path(row["evidence"]).parent.name in PACKETS:
                writers.add(extent)
    require(all(fdes[a] == z for a, z in leads | writers), "FDE drift")
    for group, spans in [("mapped leads", leads), ("exact registered spans", leads & registered),
                         ("writer spans in inventory", leads & writers),
                         ("writer spans outside inventory", writers - leads),
                         ("unregistered leads", leads - registered)]:
        print(group, len(spans), sum(z-a for a, z in spans), "bytes")
    for a, z in sorted(leads - registered):
        print(f"open {a:#x}..{z:#x} ({z-a})")
    with node.open("rb") as stream:
        audit_edges(ELFFile(stream), fdes)


if __name__ == "__main__":
    main()
