#!/usr/bin/env python3
"""Verify the RE-011 journaled SSTORE/database packet against node #115.

Static only: the pinned ELF is parsed and decoded with Capstone, never run.
Checks, in order: target digest; retained instruction windows decoded from
their enclosing FDE starts; binary facts (instructions, call and RIP targets,
relocations, jump-table entries, panic Location records, literals and two
twin-body comparisons); corruption controls that must each break a fact
check; the Rust `KECCAK_EMPTY` constant against the literal; and the four
logical vector files, regenerated from the three merged target-validated
models and their retained real-code rows, plus row-corruption controls.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = ROOT / "src/node115-sstore-journaled"


def require(condition, label):
    if not condition:
        raise ValueError(label)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Overlay:
    """In-memory byte replacement over the authenticated image."""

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


def decode_one(image, decoder, address):
    rows = list(decoder.disasm(image.get(address, 15), address, count=1))
    require(len(rows) == 1, f"decode {address:#x}")
    return rows[0]


def target_of(row):
    """Resolved RIP-relative memory target or immediate branch/call target."""
    for operand in row.operands:
        if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
            return row.address + row.size + operand.mem.disp
    if row.group(capstone.CS_GRP_JUMP) or row.group(capstone.CS_GRP_CALL):
        if len(row.operands) == 1 and row.operands[0].type == X86_OP_IMM:
            return row.operands[0].imm
    return None


def fde_rows(image, decoder, fdes, start):
    matches = [f for f in fdes if f["start"] == start]
    require(len(matches) == 1, f"FDE at {start:#x}")
    f = matches[0]
    rows = list(decoder.disasm(image.get(f["start"], f["end"] - f["start"]), f["start"]))
    require(rows and rows[-1].address + rows[-1].size == f["end"], f"FDE {start:#x} decodes to its end")
    return f["start"], f["end"], rows


def check_twin(image, decoder, fdes, fact):
    """Two FDE bodies must match instruction for instruction: equal bytes for
    target-free instructions, equal function offsets for internal targets and
    equal external targets except at the listed difference sites."""
    sa, ea, ra = fde_rows(image, decoder, fdes, int(fact["a"], 16))
    sb, eb, rb = fde_rows(image, decoder, fdes, int(fact["b"], 16))
    require(ea - sa == eb - sb and len(ra) == len(rb), fact["label"] + ": size")
    allowed = {tuple(int(x, 16) for x in d) for d in fact["differences"]}
    used = set()
    for x, y in zip(ra, rb):
        require(x.size == y.size and x.mnemonic == y.mnemonic, fact["label"] + f": shape at {x.address:#x}")
        tx, ty = target_of(x), target_of(y)
        if tx is None and ty is None:
            require(x.bytes == y.bytes, fact["label"] + f": bytes at {x.address:#x}")
            continue
        require(tx is not None and ty is not None, fact["label"] + f": operand kind at {x.address:#x}")
        if sa <= tx < ea or sb <= ty < eb:
            require(tx - sa == ty - sb, fact["label"] + f": internal target at {x.address:#x}")
            continue
        if tx == ty:
            continue
        key = (x.address, tx, y.address, ty)
        require(key in allowed, fact["label"] + f": unexplained external target at {x.address:#x}")
        used.add(key)
    require(used == allowed, fact["label"] + ": every listed difference occurs")


def check_facts(image, relocations, packet, decoder, fdes):
    for fact in packet["facts"]:
        kind = fact["kind"]
        if kind == "twin":
            check_twin(image, decoder, fdes, fact)
            continue
        address = int(fact["address"], 16)
        if kind == "bytes":
            expected = bytes.fromhex(fact["hex"])
            require(image.get(address, len(expected)) == expected, fact["label"])
        elif kind == "literal":
            expected = fact["ascii"].encode("ascii")
            require(image.get(address, len(expected)) == expected, fact["label"])
        elif kind == "relocation":
            observed = relocations.get(address)
            require(observed is not None and observed[0] == 8 and observed[1] == int(fact["target"], 16), fact["label"])
        elif kind == "relative_word":
            displacement = struct.unpack("<i", image.get(address, 4))[0]
            require(int(fact["base"], 16) + displacement == int(fact["target"], 16), fact["label"])
        elif kind == "location":
            observed = relocations.get(address)
            require(observed is not None and observed[0] == 8 and observed[1] == int(fact["file"], 16), fact["label"])
            length, line, column = struct.unpack("<QII", image.get(address + 8, 16))
            require((length, line, column) == (fact["length"], fact["line"], fact["column"]), fact["label"])
        else:
            row = decode_one(image, decoder, address)
            if kind == "instruction":
                require((row.mnemonic, row.op_str) == (fact["mnemonic"], fact["operands"]), fact["label"])
            elif kind in ("direct", "rip"):
                require(row.mnemonic == fact["mnemonic"] and target_of(row) == int(fact["target"], 16), fact["label"])
                if kind == "direct":
                    require(row.operands[0].type == X86_OP_IMM, fact["label"])
            else:
                raise ValueError("unknown fact kind " + kind)


def apply_control(image, relocations, control):
    address = int(control["address"], 16)
    if control["kind"] == "bytes":
        replacement = bytes.fromhex(control["replacement_hex"])
        require(image.get(address, len(replacement)) != replacement, "control must change input")
        return Overlay(image, address, replacement), relocations
    if control["kind"] == "relocation":
        altered = dict(relocations)
        old = relocations[address]
        new_target = int(control["target"], 16)
        require(old[1] != new_target, "control must change relocation")
        altered[address] = (old[0], new_target, old[2])
        return image, altered
    raise ValueError("unknown control")


def check_binary(packet, data):
    require(capstone.__version__ == "5.0.7", "use recorded Capstone 5.0.7")
    helper = load_module("node115_elf_support", ROOT / "research/work-items/RE-001-node115-registry-row-labels/verify.py")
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
        # Decode from the FDE start so an interior byte cannot pose as an
        # instruction boundary, then keep only the retained window.
        f = enclosing[0]
        decoded = list(decoder.disasm(image.get(f["start"], f["end"] - f["start"]), f["start"]))
        rows = [r for r in decoded if start <= r.address < end]
        require(rows and rows[0].address == start and rows[-1].address + rows[-1].size == end, "window instruction boundaries")
        raw = image.get(start, end - start)
        require(hashlib.sha256(raw).hexdigest() == window["sha256"], "window SHA-256")
        require([[hex(r.address), r.bytes.hex(), f"{r.mnemonic} {r.op_str}"] for r in rows] == window["rows"], "retained rows")
        byte_count += len(raw)
        row_count += len(rows)
    check_facts(image, relocations, packet, decoder, fdes)
    rejected = []
    for control in packet["controls"]:
        altered_image, altered_relocations = apply_control(image, relocations, control)
        try:
            # The digest and window checks are bypassed on purpose: each
            # corruption must be caught by the semantic fact checks alone.
            check_facts(altered_image, altered_relocations, packet, decoder, fdes)
        except ValueError:
            rejected.append(control["label"])
            continue
        raise ValueError("corruption accepted: " + control["label"])
    literal = image.get(int(packet["rust_constant"]["address"], 16), 32)
    source = (CRATE / "lib.rs").read_text()
    match = re.search(r"pub const KECCAK_EMPTY: \[u8; 32\] = \[([^\]]*)\];", source)
    require(match is not None, "Rust KECCAK_EMPTY present")
    rust_bytes = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", match.group(1)))
    require(rust_bytes == literal, "Rust KECCAK_EMPTY equals the binary literal")
    return {"windows": len(packet["windows"]), "window_bytes": byte_count, "window_rows": row_count,
            "facts": len(packet["facts"]), "controls_rejected": len(rejected)}


def check_vectors():
    projection = load_module("re11_journaled_projection", HERE / "project_vectors.py")
    built = projection.build()
    summary = {}
    for name, text in built.items():
        committed = (CRATE / "tests" / name).read_text()
        require(committed == text, f"{name} equals the regenerated projection")
        summary[name] = {"lines": text.count("\n") - 1, "sha256": hashlib.sha256(text.encode()).hexdigest()}
    # Row controls: a changed retained real-code result must stop the projection.
    original = projection.rows_of
    controls = 0
    for packet, run in (("RE-011-storage-warm-cold-115", lambda: projection.project_family_a(projection.load_tool("re11_storage_warm115"), {})),
                        ("RE-011-storage-cache-load-115", lambda: projection.project_family_b(projection.load_tool("re11_storage_cache_load115"))),
                        ("RE-011-sstore-gas-refund-115", lambda: projection.project_handlers(projection.load_tool("re11_sstore_gas115")))):
        def corrupted(name, packet=packet):
            rows = original(name)
            if name == packet:
                rows[0] = dict(rows[0], result=rows[0]["result"].replace("=", "=9", 1))
            return rows
        projection.rows_of = corrupted
        try:
            run()
        except SystemExit:
            controls += 1
        else:
            raise ValueError("vector control accepted for " + packet)
        finally:
            projection.rows_of = original
    return summary, controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--binary-only", action="store_true", help="skip the vector regeneration")
    args = parser.parse_args()
    packet = json.loads((HERE / "records.json").read_text())
    data = args.target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet["target_sha256"], "target SHA-256")
    result = check_binary(packet, data)
    if not args.binary_only:
        result["vectors"], result["vector_controls_rejected"] = check_vectors()
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        print(f"verify: {error}", file=sys.stderr)
        sys.exit(1)
