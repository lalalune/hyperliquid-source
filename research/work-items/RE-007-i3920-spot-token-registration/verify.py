"""Offline static evidence for the two signed #115 spot token registration arms."""

import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Image, TARGET, TARGET_NAMES, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MODULE = "src/hl-node/src/spot_token_deployment.rs"
ACTIONS = "research/work-items/RE-005-node115-spot-deploy/actions.tsv"
SINK = 0x3C48B40
# (FDE, LEA, table VA, width in signed dwords, observed case destinations).
TABLES = (
    (0x2948700, 0x29487EC, 0x5FE5F4, 16, {0: 0x29487FC, 1: 0x2948C73}),
    (0x2C58950, 0x2C58982, 0x60AEAC, 16, {0: 0x2C58ADA, 1: 0x2C58ADA}),
    (0x2C57B00, 0x2C57B37, 0x60AE6C, 16, {0: 0x2C57C77, 1: 0x2C57C77}),
    (0x3FBB2A0, 0x3FBB2DD, 0x7BF998, 24, {19: 0x3FBB38E}),
)
LITERALS = {
    0x7BC5FE: b"must have szDecimals <= weiDecimals <= 10",
    0x60E648: b"Native token already exists",
}
# Normal control flow. Calls may return. Ignore unwinding. Each instruction
# after the starting point must be reachable only through its predecessor.
CHAINS = (
    (0x2948700, 0x29487FC, 0x2948828, 0x294888F, 0x29488AF, 0x2948CAF),
    (0x2948700, 0x2948C73, 0x2948C99, 0x2948CAA, 0x2948CAF),
    (0x2C56DB0, 0x2C56DB0, 0x2C56E78, 0x2C56FF3, 0x2C57024),
    (0x2C4E2C0, 0x2C4E3E7, 0x2C4E413, 0x2C4E444, 0x2C4E3BE),
    (0x2C54DE0, 0x2C54DE0, 0x2C54E7B, 0x2C54F3B, 0x2C54FA9),
    (SINK, SINK, 0x3C48C10, 0x3C48F91, 0x3C48FBF, 0x3C48FF1,
     0x3C49014, 0x3C491BA, 0x3C491C8),
    (0x2C51F20, 0x2C51F20, 0x2C51FC8, 0x2C52057, 0x2C52209,
     0x2C52271, 0x2C52288, 0x2C52290, 0x2C522A4, 0x2C523B9),
    (0x2C51F20, 0x2C51F20, 0x2C52057, 0x2C52209, 0x2C523CA),
)


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rip(i):
    if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands):
        return i.address + i.size + i.disp
    return None


def check_instruction(i, row):
    va = row["va"]
    require(i.address == int(va, 16), f"bad instruction boundary {va}")
    asm = (i.mnemonic + " " + i.op_str).rstrip()
    require(asm == row["x86_64"], f"bad instruction {va}")
    require((hex(rip(i)) if rip(i) is not None else "-") == row["rip_target"], f"bad RIP {va}")
    require(i.bytes.hex() == row["bytes"], f"bad encoding {va}")


def check_rela(relocs, slot, dst):
    require(relocs.get(slot) == [(8, dst)], f"bad RELATIVE {slot:#x}")


def check_table(raw, base, cases):
    targets = [base + val for val, in struct.iter_unpack("<i", raw)]
    for index, expected in cases.items():
        require(targets[index] == expected, f"bad table {base:#x} case {index}")
    return targets


def reachable(code, start, stop):
    """Reachable up to (and including) stop, with all paths truncated there."""
    seen = set()
    pending = [start]
    while pending:
        a = pending.pop()
        if a in seen:
            continue
        seen.add(a)
        i = code[a]
        if a == stop or i.group(cs.CS_GRP_RET) or i.mnemonic == "ud2":
            continue
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == X86_OP_IMM, f"indirect control flow at {a:#x}")
            pending.append(i.operands[0].imm)
            if i.mnemonic == "jmp":
                continue
        # Stop at a terminal call on the FDE boundary, e.g. _Unwind_Resume.
        if i.mnemonic != "call" or a + i.size in code:
            pending.append(a + i.size)
    return seen


def check_chain(code, start, *sites):
    reached = reachable(code, start, sites[-1])
    for point in sites:
        require(point in reached, f"unreachable {point:#x}")
    for earlier, later in zip(sites, sites[1:]):
        require(later not in reachable(code, start, earlier), f"bypassed {earlier:#x}")


def expect_rejection(controls, label, operation, *args):
    try:
        operation(*args)
    except ValueError as exc:
        controls[label] = str(exc)
    else:
        raise ValueError(f"corruption accepted: {label}")


def collect():
    data = (ROOT / TARGET).read_bytes()
    require(digest(data) == SHA, "need Linux x86-64 node #115")
    t = Image(data, TARGET_NAMES)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    with (HERE / "anchors.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    by_va = {int(row["va"], 16): row for row in rows}
    require(len(by_va) == len(rows) == 367, "anchor inventory")
    slots = {int(row["rip_target"], 16): [] for row in rows if row["relative_addend"] != "-"}
    s = t.secs[".rela.dyn"]
    for va, info, add in struct.iter_unpack("<QQq", data[s["offset"]:s["offset"] + s["size"]]):
        if va in slots:
            slots[va].append((info, add))

    def rodata(va, size):
        at = t._offset(".rodata", va)
        t._offset(".rodata", va + size - 1)
        return data[at:at + size]

    controls, frames, code = {}, {}, {}
    for start in sorted({int(row["fde"], 16) for row in rows}):
        end = t.fdes[start]["end"]
        body = t.body(start, end - start)
        insts = {i.address: i for i in md.disasm(body, start)}
        require(sum(i.size for i in insts.values()) == end - start, f"decode {start:#x}")
        code[start] = insts
        frames[hex(start)] = {"end_exclusive": hex(end), "bytes": len(body),
                              "instructions": len(insts), "sha256": digest(body)}
        if start == SINK:
            peer = json.loads((HERE.parent / "RE-007-i3920-deploy-check/records.json").read_text())
            record = peer["records"][0]
            require(peer["target_sha256"] == SHA and record["start"] == start and
                    record["end"] == end and record["target_body_sha256"] == digest(body),
                    "registration body differs from independent comparison packet")
    for a, row in by_va.items():
        i = code[int(row["fde"], 16)][a]
        check_instruction(i, row)
        if row["relative_addend"] != "-":
            check_rela(slots, rip(i), int(row["relative_addend"], 16))

    tables = {}
    for start, site, base, n, cases in TABLES:
        require(rip(code[start][site]) == base, f"table reference {site:#x}")
        raw = rodata(base, 4 * n)
        targets = check_table(raw, base, cases)
        require(all(x in code[start] for x in targets), f"non-boundary case at {base:#x}")
        tables[hex(base)] = {"bytes": raw.hex(), "targets": list(map(hex, targets))}
        for j in cases:
            corrupt = bytearray(raw)
            corrupt[j * 4] ^= 1
            expect_rejection(controls, f"table {base:#x} case {j}", check_table, corrupt, base, cases)
    for addr, expected in LITERALS.items():
        require(rodata(addr, len(expected)) == expected, f"literal {addr:#x}")
    for fde, *chain in CHAINS:
        check_chain(code[fde], *chain)
    common = code[0x2C51F20]
    for start, forbidden in ((0x2C523BF, 0x2C52209), (0x2C523CA, 0x2C52271),
                             (0x2C520AB, 0x2C52057), (0x2C5215D, 0x2C52209)):
        require(forbidden not in reachable(common, start, None), f"bad exit at {start:#x}")
    # Deliberately bypass the registration call while leaving the hold reachable.
    altered = dict(common)
    branch = common[0x2C51FD7]
    raw = bytearray(branch.bytes)
    struct.pack_into("<i", raw, branch.imm_offset, 0x2C52209 - branch.address - branch.size)
    altered[branch.address] = next(md.disasm(raw, branch.address))
    expect_rejection(controls, "hold before registration", check_chain,
                     altered, 0x2C51F20, 0x2C52057, 0x2C52209)
    for a in (0x294888F, 0x2C56DD3, 0x2C56FE1, 0x2C57001, 0x2C4E45C, 0x2C54FA9,
              0x2C52211, 0x2C52225, 0x2C523CA, 0x3C48F23, 0x3C49014):
        row = by_va[a]
        i = code[int(row["fde"], 16)][a]
        raw = bytearray(i.bytes)
        raw[i.imm_offset or i.disp_offset] ^= 1
        mutant = next(md.disasm(raw, a))
        expect_rejection(controls, f"operand {a:#x}", check_instruction, mutant, row)
    for slot, relocs in slots.items():
        info, add = relocs[0]
        expect_rejection(controls, f"relocation {slot:#x}", check_rela,
                         {slot: [(info, add ^ 1)]}, slot, add)
    module = (ROOT / MODULE).read_bytes()
    production, marker, _ = module.partition(b"#[cfg(test)]")
    require(bool(marker), "missing test boundary")
    return {
        "production_sha256": digest(production),
        "target_sha256": SHA, "anchors": len(rows), "relative_slots": len(slots),
        "inputs_sha256": {p: digest((ROOT / p).read_bytes()) for p in (MODULE, ACTIONS)},
        "frames": frames, "tables": tables, "literals": {hex(k): v.decode() for k, v in LITERALS.items()},
        "normal_path_checks": len(CHAINS), "corruptions_rejected": controls,
    }


if __name__ == "__main__":
    observed = collect()
    require(observed == json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304), "packet drift")
    print("PASS #115 static spot registration")
    print(f"{len(observed['frames'])} FDEs, {observed['anchors']} instructions checked, "
          f"{observed['relative_slots']} RELATIVE slots, {len(observed['tables'])} tables")
    print(f"{len(CHAINS)} ordered paths, 4 exit checks, "
          f"{len(observed['corruptions_rejected'])} corruptions rejected")
