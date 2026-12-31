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


EXPECTED_README_MD_EXACT = ['# Node 115 ClientBlocks decode ownership', '', 'Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '', 'The earlier ClientBlocks grammar packet identifies `0x5ab7f10 -> 0x4fbad90`, the decoded block, attachment vector, and Arc wrappers, while explicitly excluding allocation and destruction. On the selected non-signed-minimum block-result arm, `0x4fbad90` receives the block from `0x4fb7760`, builds a `0x368`-byte allocation with two initial count words of one, and then calls `0x5824840` for the attachment vector. A signed-minimum result with tag `0x12` instead reaches the attachment decoder with the returned owner pointer and bypasses that allocation; the later release applies to that returned owner as well. If that vector returns tag `0x12`, it builds a separate `0x28`-byte allocation with two count words of one and writes the two allocation pointers to output +8 and +0x10, with tag `0x12`. Adapter `0x5ab7f10` forwards that selected pair.', '', "If the attachment vector instead returns an error, the decoder copies the error to its result and atomically decrements the first count of the already allocated block. On a zero result it passes that same allocation's pointer slot to the relocated `0x5a8d7c0` cleanup. This binds the failure cleanup to the allocation made before the vector call, rather than supplying an unrelated pointer. Under normal cleanup returns, `0x5a8d7c0` releases its +0x10-counted backing region at 32 bytes per item, calls inline cleanup at +0x28 and +0x188, and decrements the second count at +8 before a conditional `0x368`-byte release. The previously studied `0x5a8b3e0` callback handles the corresponding 0x28-sized owner: it walks its +0x20 count through 40-byte items, conditionally releases each nested reference, releases the +0x10-capacity backing storage, and decrements its second count before conditional owner release. The element decoder itself does not invoke this latter callback; the enclosing vector error path below can do so for an earlier successful pair.", '', 'On the selected outer success arm, `0x5aac96c` supplies `0x5ab7f10` as callback to `0x5824f20`. A successful callback returns the two pointers at +8/+0x10; the vector helper appends them as one 16-byte row. If a later callback fails, the helper preserves that error, calls `0x5b4c550` on the accumulated rows, and then releases the vector backing allocation. Under normal cleanup returns, `0x5b4c550` walks each pair in order, decrements each first count, invokes `0x5a8d7c0` for a zero transition, then decrements the second and invokes `0x5a8b3e0` for a zero transition. This binds both actual decoder-produced owners to partial-prefix cleanup; it does not assert cleanup completed if a destructor unwinds.', '', 'This is a selected decode/ownership boundary, not an end-to-end cache or RPC-store trace. Matching sizes and callbacks alone do not prove the decoded pair enters the NV-stream collection or a particular store. Valid input memory, allocator behavior, helper returns and refcount invariants are premises; allocator failure, general unwind, concurrent lifetime and complete destruction of helper-owned subobjects remain open. The separate NV-stream consumer is prior evidence; its input identity is not newly established here.', '', 'Credits: [#5061](https://github.com/lalalune/hyperliquid-source/pull/5061) for the outer callback binding and vector budgeting; [#2916](https://github.com/lalalune/hyperliquid-source/pull/2916) for the decode graph; and [#3979](https://github.com/lalalune/hyperliquid-source/pull/3979) for the prior pair cleanup and both callback contracts. No native process or captured instruction was executed or emulated.', '', 'Reproduce with `PYTHONPATH=/path/to/capstone-and-pyelftools python3 research/work-items/RE-001-node115-clientblocks-decode-ownership/verify.py --target artifacts/node/115/hl-node`. The packet authenticates seven windows and relocated callback identities, and rejects altered instruction or relocation facts. No component gate or complete source equivalence is claimed.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    args = parser.parse_args()
    packet = json.loads((HERE / "records.json").read_text())
    data = args.target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet["target_sha256"], "target SHA-256")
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
