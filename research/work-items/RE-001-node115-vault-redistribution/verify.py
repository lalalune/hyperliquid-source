#!/usr/bin/env python3
"""Verify a bounded static packet against the original pinned node #115 ELF.

No native code is executed. Corruption controls exercise semantic checks with
in-memory overlays after the original target digest has been authenticated.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"



EXPECTED_RECORDS = {'issue': 3925, 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'windows': [('0x44aee1e', '0x44aee51', ['0x44ae810', '0x44af2e1'], '60ee424b3e4f2985f559ee1cda2958464e5a53b698fbc5fb1d6ba9c19841ac61', 11), ('0x44ad9e0', '0x44ae31f', ['0x44ad9e0', '0x44ae31f'], '9f0a86b1faa630a216dd9eb8e301bf2799c88ae7d62e7a501de44a51f9da38ab', 543), ('0x3bcc440', '0x3bcc5a2', ['0x3bcc440', '0x3bcc5a2'], '20aba388c9fce007bb04a2d83983211e12bc0b4b2e84a5c46329ede188a933a7', 85), ('0x3dda220', '0x3dda5ae', ['0x3dda220', '0x3dda5ae'], 'b2f9f8c57e80bf5520b6bf46e798d317b922f76bc1f4e96ac0f8319d59924e35', 210), ('0x3cd3dd0', '0x3cd421f', ['0x3cd3dd0', '0x3cd421f'], 'dcbbdb75578d4d721d85c0ca440cf18f2a4f1f5262e481d9b5371ac884ee5226', 252), ('0x3f170d0', '0x3f171d0', ['0x3f170d0', '0x3f171d0'], 'f36be03e02d733e95992d31240a4a5cfff9a9a3bcbb9af2b3f258c3301134e29', 71), ('0x3cd3550', '0x3cd39af', ['0x3cd3550', '0x3cd39af'], '4b9fca81b56fd8834c8f91f21c2cf7696fc6536cb541387f029ec63dac49e9a1', 253), ('0x3f19c20', '0x3f19d48', ['0x3f19c20', '0x3f19d48'], 'afa291537e65f8ba5db14b7451d31e5925fb8cdbaf65f5e11ae48c1a46ec7173', 77)], 'facts_sha256': '9ea7ee30d38abf711d327aa4cbe472451404d9f5bdc3ce8b598c0dd9a5816306', 'facts': 183, 'controls_sha256': '09244b741e843a9844518d4121309caa54eeec47a44bbf28cfcc86d76067a4d2', 'controls': 28, 'method_sha256': '3bf8d4ab2e41bdae46c6a4adeddfeaa39076e77e91e70ec54d0d7c6b57256a7f', 'limitations_sha256': '78a8206616dedf3f29072b43363ac8a89372930fa149c311c119a8b52d832b96'}


def _records_sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def records_summary(packet):
    return {"issue": packet.get("issue"), "target_sha256": packet.get("target_sha256"),
            "windows": [(w.get("start"), w.get("end"), w.get("fde"), w.get("sha256"), len(w.get("rows") or []))
                        for w in packet.get("windows") or []],
            "facts_sha256": _records_sha(packet.get("facts")), "facts": len(packet.get("facts") or []),
            "controls_sha256": _records_sha(packet.get("controls")), "controls": len(packet.get("controls") or []),
            "method_sha256": _records_sha(packet.get("method")),
            "limitations_sha256": _records_sha(packet.get("limitations"))}


def records_mismatch(summary):
    return None if summary == EXPECTED_RECORDS else 'records.json'

def require(condition, label):
    if not condition:
        raise ValueError(label)


class Overlay:
    def __init__(self, image, address, replacement):
        self.image, self.address, self.replacement = image, address, replacement
        self.sections = image.sections

    def get(self, address, size):
        result = bytearray(self.image.get(address, size))
        for i, value in enumerate(self.replacement):
            relative = self.address + i - address
            if 0 <= relative < size:
                result[relative] = value
        return bytes(result)


def check_facts(image, relocations, packet, decoder):
    for fact in packet["facts"]:
        address = int(fact["address"], 16)
        kind = fact["kind"]
        if kind == "bytes":
            expected = bytes.fromhex(fact["hex"])
            require(image.get(address, len(expected)) == expected, fact["label"])
            continue
        if kind == "relative_word":
            displacement = struct.unpack("<i", image.get(address, 4))[0]
            require(int(fact["base"], 16) + displacement == int(fact["target"], 16), fact["label"])
            continue
        if kind == "import":
            observed = relocations.get(address)
            require(observed is not None and observed[0] & 0xffffffff == 6, fact["label"])
            sections = {s["name"]: s for s in image.sections}
            symbol_address = sections[".dynsym"]["address"] + (observed[0] >> 32) * 24
            name_offset = struct.unpack("<I", image.get(symbol_address, 4))[0]
            expected = fact["name"].encode("ascii") + b"\0"
            require(image.get(sections[".dynstr"]["address"] + name_offset, len(expected)) == expected, fact["label"])
            continue
        if kind == "literal":
            require(image.get(address, len(fact["ascii"])) == fact["ascii"].encode("ascii"), fact["label"])
            continue
        if kind == "relocation":
            observed = relocations.get(address)
            require(observed is not None and observed[0] == 8 and observed[1] == int(fact["target"], 16), fact["label"])
            continue
        rows = list(decoder.disasm(image.get(address, 15), address, count=1))
        require(len(rows) == 1, fact["label"])
        row = rows[0]
        if kind == "instruction":
            require((row.mnemonic, row.op_str) == (fact["mnemonic"], fact["operands"]), fact["label"])
        elif kind == "direct":
            require(row.mnemonic == fact["mnemonic"] and len(row.operands) == 1 and row.operands[0].type == X86_OP_IMM and row.operands[0].imm == int(fact["target"], 16), fact["label"])
        elif kind == "rip":
            operands = [o for o in row.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
            require(row.mnemonic == fact["mnemonic"] and len(operands) == 1 and row.address + row.size + operands[0].mem.disp == int(fact["target"], 16), fact["label"])
            if "register" in fact:
                require(row.reg_name(row.operands[0].reg) == fact["register"], fact["label"])
        else:
            raise ValueError("unknown fact kind")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    args = parser.parse_args()
    packet = json.loads((HERE / "records.json").read_text())
    data = args.target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet["target_sha256"], "target SHA-256")
    require(records_mismatch(records_summary(packet)) is None, "records.json mismatch")
    require(capstone.__version__ == "5.0.7", "use recorded Capstone 5.0.7")
    helper_path = ROOT / "research/work-items/RE-001-node115-registry-row-labels/verify.py"
    spec = importlib.util.spec_from_file_location("node115_elf_support", helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    image = helper.Image(data)
    relocations = image.relocs()
    _, fdes = helper.eh_frame_records(data, image.sections)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    byte_count = row_count = 0
    for window in packet["windows"]:
        start, end = int(window["start"], 16), int(window["end"], 16)
        enclosing = [f for f in fdes if f["start"] <= start and end <= f["end"]]
        require(len(enclosing) == 1 and [hex(enclosing[0]["start"]), hex(enclosing[0]["end"])] == window["fde"], "enclosing FDE")
        # Decode from the FDE boundary so an interior byte cannot impersonate
        # an instruction start, then retain only the selected window.
        f = enclosing[0]
        decoded = list(decoder.disasm(image.get(f["start"], f["end"] - f["start"]), f["start"]))
        rows = [r for r in decoded if start <= r.address < end]
        require(rows and rows[0].address == start and rows[-1].address + rows[-1].size == end, "window instruction boundaries")
        raw = image.get(start, end - start)
        require(hashlib.sha256(raw).hexdigest() == window["sha256"], "window SHA-256")
        actual = [[hex(r.address), r.bytes.hex(), r.mnemonic + " " + r.op_str] for r in rows]
        require(actual == window["rows"], "retained instruction rows")
        byte_count += len(raw)
        row_count += len(rows)
    check_facts(image, relocations, packet, decoder)
    rejected = []
    for control in packet["controls"]:
        altered_image, altered_relocations = image, relocations
        address = int(control["address"], 16)
        if control["kind"] == "bytes":
            replacement = bytes.fromhex(control["replacement_hex"])
            require(image.get(address, len(replacement)) != replacement, "control must change input")
            altered_image = Overlay(image, address, replacement)
        elif control["kind"] == "relocation":
            altered_relocations = dict(relocations)
            old = relocations[address]
            new_target = int(control.get("target", hex(old[1])), 16)
            new_info = int(control.get("info", hex(old[0])), 16)
            require((old[0], old[1]) != (new_info, new_target), "control must change relocation")
            altered_relocations[address] = (new_info, new_target, old[2])
        else:
            raise ValueError("unknown control")
        try:
            # Intentionally bypass the global digest/window comparisons here:
            # each corruption must be caught by the semantic fact checks.
            check_facts(altered_image, altered_relocations, packet, decoder)
        except ValueError:
            rejected.append(control["label"])
        else:
            raise ValueError("semantic corruption accepted: " + control["label"])
    print(json.dumps({"issue": packet["issue"], "target_sha256": PIN,
                      "selected_windows": len(packet["windows"]), "selected_bytes": byte_count,
                      "selected_instructions": row_count, "semantic_facts": len(packet["facts"]),
                      "semantic_corruptions_rejected": rejected,
                      "scope": "selected static windows, not full component or runtime equivalence"}, indent=2))


if __name__ == "__main__":
    main()
