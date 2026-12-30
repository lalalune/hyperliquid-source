#!/usr/bin/env python3
"""Authenticate selected node #115 large-sort comparison paths; never executes target code."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(value, label):
    if not value:
        raise ValueError(label)


class Image:
    def __init__(self, data):
        self.data = data
        self.sections = sections(data)

    def off(self, va, size):
        found = [s for s in self.sections if s["type"] != 8 and
                 s["address"] <= va and va + size <= s["address"] + s["size"]]
        require(len(found) == 1, f"unbacked/ambiguous VA {va:#x}")
        return found[0]["offset"] + va - found[0]["address"]

    def get(self, va, size):
        off = self.off(va, size)
        return self.data[off:off + size]

    def relocs(self):
        sec, = [s for s in self.sections if s["name"] == ".rela.dyn"]
        require(sec["size"] % 24 == 0, "partial .rela.dyn record")
        rows = {}
        for off in range(sec["offset"], sec["offset"] + sec["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", self.data, off)
            require(slot not in rows, "duplicate relocation slot")
            rows[slot] = (info, addend)
        return rows


def check_bytes(packet, get, relocs):
    for item in packet["bytes"]:
        va = int(item["address"], 16)
        expected = bytes.fromhex(item["hex"])
        require(get(va, len(expected)) == expected, item["label"])
    for item in packet["relative_relocations"]:
        slot, target = int(item["slot"], 16), int(item["target"], 16)
        require(relocs.get(slot) == (8, target), item["label"])


def direct_target(decoder, image, address, target):
    rows = list(decoder.disasm(image.get(address, 15), address, count=1))
    require(len(rows) == 1 and rows[0].mnemonic == "call" and
            len(rows[0].operands) == 1 and rows[0].operands[0].type == X86_OP_IMM and
            rows[0].operands[0].imm == target,
            f"direct call {address:#x}->{target:#x}")


def indirect_slot(decoder, image, address, slot):
    rows = list(decoder.disasm(image.get(address, 15), address, count=1))
    require(len(rows) == 1 and rows[0].mnemonic == "call", f"indirect call {address:#x}")
    mem = [op.mem for op in rows[0].operands
           if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP]
    require(len(mem) == 1 and rows[0].address + rows[0].size + mem[0].disp == slot,
            f"indirect slot {address:#x}->{slot:#x}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    args = parser.parse_args()
    packet = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    data = args.target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet["target_sha256"], "target digest")
    require(capstone.__version__ == "5.0.7", "use recorded Capstone 5.0.7")
    image = Image(data)
    _, fdes = eh_frame_records(data, image.sections)
    for item in packet["fdes"]:
        start, end = int(item["start"], 16), int(item["end"], 16)
        found = [f for f in fdes if f["start"] == start and f["end"] == end]
        require(len(found) == 1, f"FDE {start:#x}..{end:#x}")
        require(hashlib.sha256(image.get(start, end - start)).hexdigest() == item["sha256"],
                f"FDE body digest {start:#x}")
    relocs = image.relocs()
    check_bytes(packet, image.get, relocs)

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    for edge in packet["calls"]:
        site, target = int(edge["site"], 16), int(edge["target"], 16)
        if edge["kind"] == "direct":
            direct_target(decoder, image, site, target)
        else:
            indirect_slot(decoder, image, site, int(edge["slot"], 16))
            require(relocs[int(edge["slot"], 16)] == (8, target),
                    f"resolved call target {site:#x}->{target:#x}")

    rejected = []
    for item in packet["bytes"]:
        address = int(item["address"], 16)
        original = bytes.fromhex(item["hex"])
        changed = bytes([original[0] ^ 1]) + original[1:]

        def corrupt_get(va, size, address=address, changed=changed):
            if va == address and size == len(changed):
                return changed
            return image.get(va, size)

        try:
            check_bytes(packet, corrupt_get, relocs)
        except ValueError:
            rejected.append(item["label"])
        else:
            raise ValueError("byte corruption accepted: " + item["label"])

    slot = int(packet["relative_relocations"][0]["slot"], 16)
    info, addend = relocs[slot]
    bad_relocs = dict(relocs)
    bad_relocs[slot] = (info, addend ^ 1)
    try:
        check_bytes(packet, image.get, bad_relocs)
    except ValueError:
        rejected.append("relative relocation target")
    else:
        raise ValueError("relocation corruption accepted")

    print(json.dumps({
        "task_id": packet["task_id"],
        "target_sha256": PIN,
        "authenticated_fdes": len(packet["fdes"]),
        "byte_witnesses": len(packet["bytes"]),
        "relative_relocations": len(packet["relative_relocations"]),
        "resolved_call_edges": len(packet["calls"]),
        "corruptions_rejected": len(rejected),
        "scope": "selected static comparison/call paths; no runtime or full-sort equivalence",
    }, indent=2))


if __name__ == "__main__":
    main()
