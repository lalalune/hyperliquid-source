"""Static #115 batch writer and sizing pass. No code from the ELF is executed."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone as cs
from capstone import x86_const as x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
UPPER = ROOT / "research/work-items/RE-005-ser-b-upper-codecs"
V = runpy.run_path(str(UPPER / "verify.py"))
require, read = V["require"], V["read"]
BATCH, SIZE, WRITE = 0x5823210, 0x581DC30, 0x581D360
EXTENTS = {BATCH: 621, SIZE: 1824, WRITE: 2244}
TABLE = {SIZE: 0x935B00, WRITE: 0x935ADC}
ROLES = ["header", "client", "vote", "timeout_vote", "timeout", "status", "pair",
         "bytes", "number_hash"]
# Expected direct payload calls per arm in instruction address order.
PAYLOAD = {
    SIZE: [
        [0x5967F70, 0x5967290], [0x4FB64C0], [0x5967F70, 0x5966CD0],
        [0x5967F70, 0x59677C0], [0x5822B90, 0x59668D0, 0x5200810, 0x58267A0],
        [0x5967F70, 0x5B56070], [0x5967F70, 0x58220E0, 0x5822B90],
        [0x5822B90], [0x5822B90],
    ],
    WRITE: [
        [0x59681D0, 0x5967060], [0x4FB65F0], [0x59681D0, 0x5966B90],
        [0x59681D0, 0x59676C0], [0x5822910, 0x5966A30, 0x51FFDE0, 0x58263C0],
        [0x59681D0, 0x5B561E0], [0x59681D0, 0x5B5B360], [0x5822910], [0x5822910],
    ],
}


def load():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(len(data) == 105896032 and V["digest"](data) == V["SHA"], "node #115")
    return V["UW"]["Target"](data)


def reachable(code, entry):
    """Follow both conditional successors and stop at returns and overflow panics."""
    seen, work = set(), [entry]
    while work:
        pc = work.pop()
        if pc in seen:
            continue
        require(pc in code, "branch outside instructions")
        seen.add(pc)
        ins = code[pc]
        if ins.mnemonic == "ret":
            continue
        if ins.group(cs.CS_GRP_JUMP):
            require(ins.operands[0].type == x86.X86_OP_IMM, "unexpected indirect branch")
            work.append(ins.operands[0].imm)
            if ins.mnemonic == "jmp":
                continue
        if ins.mnemonic == "call" and ins.operands[0].type == x86.X86_OP_MEM:
            if pc + ins.size + ins.disp == 0x64DF520:
                continue
        work.append(pc + ins.size)
    return [code[pc] for pc in sorted(seen)]


def dispatch(t, a, code, refs):
    table = TABLE[a]
    require(refs[0][1:] == ["data", hex(table)] and refs[1][1:] == ["indirect", "rax"],
            "jump table reference")
    branch = a + refs[1][0]
    prefix = [i.mnemonic for i in code.values() if i.address <= branch]
    require(prefix[-10:] == ["movabs", "mov", "lea", "inc", "sar", "and", "lea",
                            "movsxd", "add", "jmp"], "dispatch instructions")
    deltas = struct.unpack("<9i", read(t, ".rodata", table, 36))
    covered = {pc for pc in code if pc <= branch}
    result = []
    for tag, delta in enumerate(deltas):
        entry = table + delta
        arm = reachable(code, entry)
        pcs = {i.address for i in arm}
        covered.update(pcs)
        calls = [i.operands[0].imm for i in arm if i.mnemonic == "call"
                 and i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm != 0x5963A10]
        if a == SIZE:
            lea = code[entry]
            require(lea.mnemonic == "lea" and lea.operands[1].mem.base == x86.X86_REG_RIP,
                    "tag address")
            literal = entry + lea.size + lea.disp
            require(int.from_bytes(read(t, ".rodata", literal, 4), "little") == tag,
                    "wrong size tag")
            require(calls.pop(0) == 0x58220E0, "tag writer")
            source = hex(literal)
        else:
            stores = [i for i in arm if i.mnemonic == "mov" and i.operands[0].size == 1
                      and i.operands[0].type == x86.X86_OP_MEM
                      and i.operands[1].type == x86.X86_OP_IMM]
            require(len(stores) == 1 and stores[0].operands[1].imm == tag, "wrong vector tag")
            source = hex(stores[0].address)
        require(calls == PAYLOAD[a][tag], "wrong payload calls")
        require(all(c in t.fdes for c in calls), "payload callee boundary")
        result.append(dict(tag=tag, role=ROLES[tag], entry=hex(entry), tag_source=source,
                           reference_offsets=[r[0] for r in refs if a + r[0] in pcs]))
    require(covered == set(code), "unvisited instructions")
    return result


def generate(t):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    slots = V["dynamic"](t)
    prior = json.loads((UPPER / "records.json").read_text())["inventory"]
    require(hex(WRITE) not in prior and all(hex(a) in prior for a in [BATCH, SIZE]),
            "mapped membership")
    functions = {}
    for a, length in EXTENTS.items():
        require(t.fdes[a]["range"] == length, "extent")
        body = t.body(a, length)
        code = {i.address: i for i in md.disasm(body, a)}
        refs = V["references"](t, md, slots, a, a + length)
        row = dict(end=hex(a+length), sha256=V["digest"](body), references=refs,
                   unwind=V["check_unwind"](t, a, None),
                   incoming_slots=sorted(hex(k) for k, dest in slots.items() if dest == hex(a)))
        if a == BATCH:
            require(refs == prior[hex(a)]["references"], "caller references")
            steps = [[hex(pc), i.mnemonic, i.op_str] for pc, i in code.items()
                     if i.mnemonic in ("imul", "add") and i.operands[-1].type == x86.X86_OP_IMM
                     and abs(i.operands[-1].imm) == 376]
            require(len(steps) == 5, "element stride")
            row["stride"] = steps
        else:
            row["arms"] = dispatch(t, a, code, refs)
        functions[hex(a)] = row
    # The direct callees of the two dispatchers, plus both remaining
    # subwriters reached through the client branch.
    direct = {int(r[2], 16) for a in TABLE for r in functions[hex(a)]["references"]
              if r[1] == "call" and len(r) == 3}
    require(len(direct) == 23 and min(direct) >= V["FIRST"], "dispatch callee set")
    callees = {}
    for a in sorted(direct | {0x4E055D0, 0x5B56E10}):
        length = t.fdes[a]["range"]
        callees[hex(a)] = dict(end=hex(a+length), sha256=V["digest"](t.body(a, length)),
                               references=V["references"](t, md, slots, a, a+length),
                               unwind=V["check_unwind"](t, a, None))
    require([r[2] for r in callees["0x4fb65f0"]["references"] if r[1] == "call"] ==
            ["0x59681d0", "0x5967060", "0x4e055d0", "0x5b56e10"], "client call order")
    return dict(target=V["SHA"], functions=functions, callees=callees,
                credit=False, total_function_windows=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--registry", action="store_true")
    args = parser.parse_args()
    target = load()
    result = generate(target)
    path = HERE / "records.json"
    if args.write or args.registry:
        registry = V["registry"](target, result["functions"] | result["callees"])
        require(set(registry) == set(result["callees"]) | {hex(SIZE)}, "registry drift")
    else:
        registry = json.loads(path.read_text())["registry_snapshot"]
    result["registry_snapshot"] = registry
    if args.write:
        path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    require(result == json.loads(path.read_text()), "record drift")
    print("Node #115", result["target"])
    for a, f in result["functions"].items():
        print(a, f["end"], len(f["references"]), "references,", len(f.get("arms", [])), "arms")
    print(len(result["callees"]), "callee extents checked")
    print("Two 376-byte loops and nine paired wire tags verified. No byte or gate credit.")


if __name__ == "__main__":
    main()
