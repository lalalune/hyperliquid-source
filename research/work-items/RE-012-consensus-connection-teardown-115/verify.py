#!/usr/bin/env python3
"""Re-derive the RE-012 consensus connection-loop teardown packet from node #115.

Static reads only: the pinned ELF is parsed as data and decoded with Capstone.
No captured code is executed or emulated. Each corruption control overlays
bytes or relocations in memory after the digest check and must be rejected by
the semantic checks alone.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
R_X86_64_GLOB_DAT, R_X86_64_RELATIVE = 6, 8
BRANCHES = {"jmp", "je", "jne", "jb", "jae", "jbe", "ja", "jl", "jle", "jg", "jge", "js", "jns"}


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Image:
    def __init__(self, data, patches=None, relocations=None):
        self.data = data
        self.sections = sections(data)
        self.patches = patches or {}
        self.relocations = relocations if relocations is not None else self._relocations()

    def get(self, va, size):
        found = [s for s in self.sections if s["type"] != 8
                 and s["address"] <= va and va + size <= s["address"] + s["size"]]
        require(len(found) == 1, f"unbacked VA {va:#x}")
        offset = found[0]["offset"] + va - found[0]["address"]
        raw = bytearray(self.data[offset:offset + size])
        for address, value in self.patches.items():
            if va <= address < va + size:
                raw[address - va] = value
        return bytes(raw)

    def _relocations(self):
        rela, = [s for s in self.sections if s["name"] == ".rela.dyn"]
        result = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", self.data, off)
            require(slot not in result, "duplicate relocation slot")
            result[slot] = (info, addend)
        return result

    def import_name(self, info):
        dynsym, = [s for s in self.sections if s["name"] == ".dynsym"]
        dynstr, = [s for s in self.sections if s["name"] == ".dynstr"]
        name = struct.unpack_from("<I", self.data, dynsym["offset"] + (info >> 32) * 24)[0]
        start = dynstr["offset"] + name
        return self.data[start:self.data.index(b"\0", start)].decode("ascii")


def decode(image, start, end):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows = list(md.disasm(image.get(start, end - start), start))
    require(rows and rows[-1].address + rows[-1].size == end, f"incomplete sweep {start:#x}")
    return {r.address: r for r in rows}


def text(row):
    return f"{row.mnemonic} {row.op_str}".strip()


def rip_target(row):
    for op in row.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return row.address + row.size + op.mem.disp
    return None


def direct_target(row):
    if row.mnemonic in BRANCHES | {"call"} and len(row.operands) == 1:
        op = row.operands[0]
        if op.type == capstone.x86.X86_OP_IMM:
            return op.imm
    return None


def writes(row, register):
    """Whether Capstone reports a write to the register or a sub-register."""
    names = {register, register + "d", register + "w", register + "b"}
    return any(row.reg_name(r) in names for r in row.regs_access()[1])


def call_target(row):
    """Direct target, RIP slot or operand text of a call or indirect tail jump."""
    target, slot = direct_target(row), rip_target(row)
    if target is not None:
        return hex(target)
    return f"slot {slot:#x}" if slot is not None else row.op_str


def check(image, records, fdes):
    functions = {}
    for f in records["functions"]:
        start, end = int(f["start"], 16), int(f["end"], 16)
        require([(x["start"], x["end"]) for x in fdes if x["start"] == start] == [(start, end)],
                f"FDE extent {f['name']}")
        functions[f["name"]] = (start, end, decode(image, start, end))

    def row_at(name, address):
        rows = functions[name][2]
        require(address in rows, f"{name}: {address:#x} is not an instruction start")
        return rows[address]

    # Structural censuses run first, so a corruption is reported by the
    # census it breaks rather than by an individual instruction fact.

    # The four-entry signed state table at 0x604364.
    table = records["state_table"]
    base = int(table["address"], 16)
    for index, expected in enumerate(table["entries"]):
        offset = struct.unpack("<i", image.get(base + 4 * index, 4))[0]
        require(base + offset == int(expected, 16), f"state {index} target")

    # Only 0x2af987a stores a live state; the other two stores are unwind marks.
    start, end, rows = functions["connection_poll"]
    stores = sorted(hex(a) for a, r in rows.items()
                    if r.mnemonic == "mov" and r.op_str.startswith("byte ptr [rbx + 0x3a4],"))
    require(stores == records["state_stores"], "state-byte store census")
    # Branches into the shared epilogue come only from the pending arm and
    # the teardown, after BPL was set to 3 or 1 respectively.
    tail_lo, tail_hi = (int(x, 16) for x in records["epilogue"]["range"])
    entries = sorted([hex(a), hex(direct_target(r))] for a, r in rows.items()
                     if r.mnemonic in BRANCHES and direct_target(r) is not None
                     and tail_lo <= direct_target(r) < tail_hi and not tail_lo <= a < tail_hi)
    require(entries == records["epilogue"]["entries"], "epilogue entry census")
    # The epilogue compares r12 with [rsp + 0x68]; both stack slots it relies
    # on have exactly one writer in the poll body.
    for operand, writers in records["spills"].items():
        found = sorted(hex(a) for a, r in rows.items()
                       if r.mnemonic == "mov" and r.op_str.startswith(operand + ","))
        require(found == writers, f"spill census {operand}")
    # r12 and r13 are callee-saved, so calls preserve them; these censuses
    # list every instruction that writes them in the named ranges.
    for census in records["register_writes"]:
        found = sorted(hex(a) for a, r in rows.items()
                       if any(int(x, 16) <= a < int(y, 16) for x, y in census["ranges"])
                       and writes(r, census["register"]))
        require(found == census["writers"], f"{census['register']} write census")

    # Teardown region: every call is listed and every exit stays in the region
    # except the two out-of-line lock slow paths, which jump back into it.
    region = records["teardown"]
    lo, hi = int(region["start"], 16), int(region["end"], 16)
    calls = []
    for address in sorted(a for a in rows if lo <= a < hi):
        r = rows[address]
        if r.mnemonic == "call":
            calls.append([hex(address), call_target(r)])
        if r.mnemonic in BRANCHES:
            target = direct_target(r)
            require(target is not None and (lo <= target < hi or hex(target) in region["slow_paths"]),
                    f"teardown exit at {address:#x}")
        if r.mnemonic == "ret":
            require(hex(address) == region["ret"], "teardown return")
    require(calls == region["calls"], "teardown call census")
    for path, block in region["slow_paths"].items():
        body = [rows[a] for a in sorted(rows) if int(path, 16) <= a < int(block["end"], 16)]
        require(body and body[0].address == int(path, 16), f"slow path {path} start")
        require(body[-1].mnemonic == "jmp" and hex(direct_target(body[-1])) == block["resume"],
                f"slow path {path} resumes")
        require(all(r.mnemonic not in BRANCHES | {"ret"} for r in body[:-1]), f"slow path {path} exits")

    # Drop glue: the count's lock and lookups never appear (cancellation path),
    # and both normal drop paths call the teardown's destructor tail in order.
    glue = records["drop_glue"]
    _, _, drop_rows = functions["connection_drop"]
    forbidden = {int(x, 16) for x in glue["forbidden_targets"]}
    for r in drop_rows.values():
        require("cmpxchg" not in r.mnemonic, "drop glue takes a lock")
        require(direct_target(r) not in forbidden, "drop glue calls a count lookup")
        require(rip_target(r) not in forbidden, "drop glue calls a lock slot")
    tail = [target for address, target in calls if int(address, 16) >= int(glue["teardown_tail_from"], 16)]
    for label, ranges in glue["paths"].items():
        sequence = []
        for first, last in ranges:
            for address in sorted(a for a in drop_rows if int(first, 16) <= a < int(last, 16)):
                r = drop_rows[address]
                if r.mnemonic == "call" or (r.mnemonic == "jmp" and rip_target(r) is not None):
                    sequence.append(call_target(r))
        require(sequence == tail, f"drop glue {label} destructor sequence")

    # Every direct callee named by the packet starts its own FDE.
    starts = {x["start"] for x in fdes}
    for address in records["fde_starts"]:
        require(int(address, 16) in starts, f"callee FDE {address}")

    # Instruction facts: exact Capstone text at linear-sweep instruction starts.
    for name, address, expected in records["instructions"]:
        row = row_at(name, int(address, 16))
        require(text(row) == expected, f"{name} {address}: {expected}")

    # RIP-relative facts bind slots and literals to their relocations or bytes.
    for name, address, kind, target, value in records["rip"]:
        row = row_at(name, int(address, 16))
        slot = rip_target(row)
        require(slot == int(target, 16), f"{name} {address}: RIP target")
        if kind == "relative":
            info, addend = image.relocations.get(slot, (None, None))
            require(info == R_X86_64_RELATIVE and addend == int(value, 16), f"{address}: slot {target}")
        elif kind == "import":
            info, _ = image.relocations.get(slot, (None, None))
            require(info is not None and info & 0xffffffff == R_X86_64_GLOB_DAT
                    and image.import_name(info) == value, f"{address}: import {value}")
        elif kind == "bytes":
            expected = bytes.fromhex(value)
            require(image.get(slot, len(expected)) == expected, f"{address}: literal {target}")
        else:
            raise ValueError("unknown RIP fact")

    # Literal bytes not addressed by an instruction (the panic Location tail).
    for address, value in records["literals"]:
        expected = bytes.fromhex(value)
        require(image.get(int(address, 16), len(expected)) == expected, f"literal {address}")
    return functions


def export(functions):
    lines = []
    for name, (start, end, rows) in functions.items():
        lines.append(f"# {name} {start:#x}..{end:#x}")
        for address in sorted(rows):
            r = rows[address]
            lines.append(f"{address:#x}\t{r.bytes.hex()}\t{text(r)}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--export", action="store_true", help="rewrite disassembly.txt")
    args = parser.parse_args()
    records = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    data = args.target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == records["target_sha256"], "target SHA-256")
    require(capstone.__version__ == records["capstone"], "Capstone version")
    image = Image(data)
    _, fdes = eh_frame_records(data, image.sections)
    functions = check(image, records, fdes)
    listing = export(functions)
    if args.export:
        (HERE / "disassembly.txt").write_text(listing)
    require((HERE / "disassembly.txt").read_text() == listing, "retained disassembly")

    rejected = []
    for control in records["controls"]:
        patches, relocations = {}, image.relocations
        if "bytes" in control:
            address = int(control["address"], 16)
            replacement = bytes.fromhex(control["bytes"])
            require(image.get(address, len(replacement)) != replacement, "control changes input")
            patches = {address + i: b for i, b in enumerate(replacement)}
        else:
            slot = int(control["slot"], 16)
            info, addend = image.relocations[slot]
            relocations = dict(image.relocations)
            relocations[slot] = (info + (int(control.get("info_delta", "0"), 16) << 32),
                                 addend + int(control.get("addend_delta", "0"), 16))
        try:
            check(Image(data, patches, relocations), records, fdes)
        except ValueError as error:
            rejected.append(f"{control['label']}: {error}")
        else:
            raise SystemExit("corruption accepted: " + control["label"])
    print(json.dumps({
        "target_sha256": PIN,
        "functions": len(functions),
        "decoded_instructions": sum(len(f[2]) for f in functions.values()),
        "decoded_bytes": sum(f[1] - f[0] for f in functions.values()),
        "instruction_facts": len(records["instructions"]),
        "rip_facts": len(records["rip"]),
        "teardown_calls": len(records["teardown"]["calls"]),
        "literal_facts": len(records["literals"]),
        "controls_rejected": f"{len(rejected)}/{len(records['controls'])}",
        "rejections": rejected,
    }, indent=2))


if __name__ == "__main__":
    main()
