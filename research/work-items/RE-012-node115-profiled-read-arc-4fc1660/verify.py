"""Verify the negative #115 Arc profiled-read candidate without executing either ELF."""
import argparse
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4FC1660, 0x4FC1C58
FDE, CIE, LSDA = 0x1314054, 0x103D604, 0x386F74
CANDIDATE_SIZE = 1570
CANDIDATE_SHA256 = "01a15815e037a384c2c31669990208bcd757fdd94e09cb23e0fae17730fac653"
RUSTFLAGS = "-Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--no-relax -Awarnings"

BASE_PATH = ROOT / "research/work-items/RE-012-i3924-evm-rpc-profiled-lock-closures/verify.py"
SPEC = importlib.util.spec_from_file_location("profiled_read_arc_base", BASE_PATH)
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def candidate_symbol(elf):
    found = [(a, f) for a, f in elf.funcs.items() if "read_arc" in f[1]]
    require(len(found) == 1, "one read_arc symbol")
    a, (size, name) = found[0]
    require(size == CANDIDATE_SIZE, "candidate extent")
    return a, name


def instructions(data, va):
    out = []
    for i in MD.disasm(data, va):
        normalized = [i.mnemonic]
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                normalized.append("rip")
            elif o.type == X86_OP_IMM and i.mnemonic.startswith("j"):
                normalized.append("local" if va <= o.imm < va + len(data) else "external")
            elif o.type == X86_OP_IMM and i.mnemonic == "call":
                normalized.append("external")
            else:
                normalized.append(i.op_str)
        out.append(dict(pc=i.address, size=i.size, text=i.mnemonic + " " + i.op_str,
                        normalized=" ".join(normalized)))
    require(sum(i["size"] for i in out) == len(data), "complete disassembly")
    return out


def instruction_diff(candidate, target):
    left = instructions(candidate, 0)
    right = instructions(target, START)
    matcher = difflib.SequenceMatcher(a=[i["normalized"] for i in left],
                                      b=[i["normalized"] for i in right], autojunk=False)
    hunks = []
    equal = 0
    for tag, a0, a1, b0, b1 in matcher.get_opcodes():
        if tag == "equal":
            equal += a1 - a0
            continue
        hunks.append(dict(operation=tag,
                          candidate_start=left[a0]["pc"] if a0 < len(left) else len(candidate),
                          candidate_end=left[a1 - 1]["pc"] + left[a1 - 1]["size"] if a1 else left[a0]["pc"],
                          target_start=right[b0]["pc"] if b0 < len(right) else END,
                          target_end=right[b1 - 1]["pc"] + right[b1 - 1]["size"] if b1 else right[b0]["pc"],
                          candidate=[i["text"] for i in left[a0:a1]],
                          target=[i["text"] for i in right[b0:b1]]))
    return dict(candidate_instructions=len(left), target_instructions=len(right),
                sequence_equal_instructions=equal, hunks=hunks)


def masked_equal(candidate, target, rows):
    if len(candidate) != len(target):
        return False
    left, right = bytearray(candidate), bytearray(target)
    for row in rows:
        offset, width = row["offset"], row["width"]
        if offset < 0 or width <= 0 or offset + width > len(left):
            return False
        left[offset:offset + width] = bytes(width)
        right[offset:offset + width] = bytes(width)
    return left == right


def external_operands(data, va):
    out = {}
    for i in MD.disasm(data, va):
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                out[i.address - va + i.disp_offset] = dict(destination=i.address + i.size + o.mem.disp,
                                                             operand=i.mnemonic)
            elif o.type == X86_OP_IMM and i.mnemonic == "call" and i.size - i.imm_offset == 4:
                out[i.address - va + i.imm_offset] = dict(destination=o.imm, operand=i.mnemonic)
    return out


def target_frame(node_bytes):
    cies, frames = eh_frame_records(node_bytes)
    overlapping = [f for f in frames if f["start"] < END and f["end"] > START]
    require(len(overlapping) == 1, "one target FDE")
    frame = overlapping[0]
    require(frame["start"] == START and frame["end"] == END and frame["fde"] == FDE and
            frame["cie"] == CIE and frame["lsda"] == LSDA, "exact target FDE, CIE and LSDA")
    require(cies[frame["cie"]]["personality_slot"] == 0x64EFA28, "target personality")
    return frame


def target_observations(node):
    target_observations = target_frame(node.b)
    for pc, opcode, destination in [(0x4F1BACE, b"\xe8", START), (0x4F1B30C, b"\xe9", START)]:
        raw = node.read(pc, 5)
        require(raw[0] == opcode[0] and pc + 5 + struct.unpack_from("<i", raw, 1)[0] == destination,
                "direct caller")
    for slot, destination in [(0x64E76F8, 0x5A8C0F0), (0x64E7058, 0x4771F70),
                              (0x64E1028, 0x1562120), (0x64E0FD8, 0x5BB1A60),
                              (0x64E0FE8, 0x5BB2110)]:
        require(node.rel.get(slot) == destination, "relative destination")
    require(node.read(0x459608, 8) == struct.pack("<d", 3.0), "slow threshold")
    require(node.read(0x458D50, 8) == struct.pack("<d", 1e9), "nanosecond scale")
    require(node.read(0x4FC1677, 7) == bytes.fromhex("0fb687200b0000"), "enable offset")
    require(node.read(0x4FC1692, 7) == bytes.fromhex("4c8da3a8060000"), "read lock offset")
    require(node.read(0x4FC174C, 7) == bytes.fromhex("488b83080b0000"), "Arc field offset")
    return target_observations


def compare(mine, node):
    address, symbol = candidate_symbol(mine)
    candidate = mine.read(address, CANDIDATE_SIZE)
    target = node.read(START, END - START)
    rows = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a in BASE.rows_of(mine, address, CANDIDATE_SIZE)]
    mine_ops = external_operands(candidate, address)
    target_ops = external_operands(target, START)
    require(len(target_ops) == 47, "target external operand inventory")
    relocations = []
    for row in rows:
        offset = row["offset"]
        require(offset in mine_ops, "candidate relocation is an operand")
        source = mine_ops[offset]
        target_row = target_ops.get(offset)
        relocations.append(dict(**row, candidate_destination=hex(source["destination"]),
                                candidate_operand=source["operand"],
                                target_destination_at_same_offset=hex(target_row["destination"]) if target_row else None,
                                target_operand_at_same_offset=target_row["operand"] if target_row else None))
    diff = instruction_diff(candidate, target)
    raw_equal = sum(a == b for a, b in zip(candidate, target))
    record = dict(start=START, end=END, target_size=END - START,
                  target_sha256=sha(target), target_fde=FDE, target_cie=CIE, target_lsda=LSDA,
                  candidate_size=len(candidate), candidate_sha256=sha(candidate), symbol=symbol,
                  candidate_fde_size=BASE.node_fdes(mine).get(address),
                  raw_equal_bytes_at_same_offsets=raw_equal,
                  relocation_qualified=masked_equal(candidate, target, rows),
                  relocations=relocations, residual=diff)
    require(record["candidate_fde_size"] == CANDIDATE_SIZE, "candidate FDE")
    require(not record["relocation_qualified"], "negative candidate must not match")
    return record, candidate


def check(record, candidate, node):
    target = node.read(START, END - START)
    require(sha(NODE.read_bytes()) == SHA256, "node digest")
    target_observations(node)
    require(record["start"] == START and record["end"] == END and record["target_size"] == 1528,
            "target extent")
    require(record["target_sha256"] == sha(target), "target body digest")
    require((record["target_fde"], record["target_cie"], record["target_lsda"]) == (FDE, CIE, LSDA),
            "target unwind records")
    require(record["candidate_size"] == CANDIDATE_SIZE == len(candidate), "candidate size")
    require(record["candidate_sha256"] == CANDIDATE_SHA256 == sha(candidate), "candidate digest")
    rows = [{k: row[k] for k in ("offset", "width", "kind", "addend")} for row in record["relocations"]]
    require(not record["relocation_qualified"] and not masked_equal(candidate, target, rows),
            "candidate must remain unqualified")
    require(instruction_diff(candidate, target) == record["residual"], "residual CFG hunks")
    for i in range(len(candidate)):
        bad = bytearray(candidate)
        bad[i] ^= 1
        require(sha(bad) != record["candidate_sha256"], "candidate mutation control")
    require(not masked_equal(candidate, target + b"\0", rows), "length control")
    require(not masked_equal(candidate[:-1], target[:-1], rows), "truncation control")
    print("target %#x..%#x: exact FDE, caller, Arc drop and timing observations verified" % (START, END))
    print("negative candidate: %d bytes, %d relocation fields, %d residual hunks; no match" % (
        len(candidate), len(rows), len(record["residual"]["hunks"])))
    print("same-offset raw equality: %d bytes; this is diagnostic and earns no window credit" %
          record["raw_equal_bytes_at_same_offsets"])


def build(out):
    import subprocess
    out = out.resolve()
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=RUSTFLAGS)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "--quiet",
                    "--target", "x86_64-unknown-linux-gnu"], cwd=HERE / "crate", env=env, check=True)
    binary = out / "x86_64-unknown-linux-gnu/release/evm-rpc-lock-closures"
    require(binary.is_file(), "built ELF")
    return BASE.Elf(binary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.build, "--write requires --build")
    node = BASE.Elf(NODE)
    if args.build:
        record, candidate = compare(build(args.build), node)
        if args.write:
            (HERE / "candidate.bin").write_bytes(candidate)
            (HERE / "records.json").write_text(json.dumps(dict(node_sha256=SHA256, record=record), indent=2) + "\n")
        saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_222_0134)["record"]
        require(record == saved, "rebuilt record differs")
        require(candidate == (HERE / "candidate.bin").read_bytes(), "rebuilt bytes differ")
    else:
        record = json.loads((HERE / "records.json").read_text())["record"]
        candidate = (HERE / "candidate.bin").read_bytes()
    check(record, candidate, node)


if __name__ == "__main__":
    main()
