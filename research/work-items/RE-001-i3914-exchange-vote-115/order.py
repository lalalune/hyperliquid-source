"""RE-001 #3914: compare the variant coverage of the two on-hold deque comparators."""
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone as cs
from capstone import x86 as x

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
V = runpy.run_path(str(HERE / "verify.py"))
require = V["check"]
ORDER, FIRST, SECOND = 0x1D68EC0, 0x24A8B30, 0x57D5580
PRETTY = 0x46BD4E0


def prior(name):
    doc = json.loads((HERE.parent / name).read_bytes())
    require(doc["target_sha256"] == V["SHA"], "different capture")
    return doc


def relative(raw, addr, off):
    return addr + off + 4 + struct.unpack_from("<i", raw, off)[0]


def table(image, va, count):
    start = image._offset(".rodata", va)
    return [va + off for off in struct.unpack_from(f"<{count}i", image.data, start)]


def variants(path):
    text = path.read_text().split("pub enum VoteGlobalAction {", 1)[1].split("\n}", 1)[0]
    return re.findall(r'^    (?:#\[serde\(rename = "(\w+)"\)\]\n    )?(\w+)', text, re.M)


def named(image):
    # Re-read the caller's four string pointers and lengths, including the type name.
    pretty = prior("RE-005-i3912-vote-global-pretty-dispatch/census.json")
    site = 0x36B0549
    base = site - 95
    block = image.body(base, 100)
    require(block.hex() == pretty["caller"]["block"] and relative(block, base, 96) == PRETTY, "writer")
    for off, text in zip((4, 24, 45, 66), (b"Action", b"VoteGlobal", b"type", b"VoteGlobalAction")):
        addr = relative(block, base, off+3)
        start = image._offset(".rodata", addr)
        length, = struct.unpack_from("<I", block, off + (16 if off == 4 else 17))
        require(image.data[start:start+length] == text, "name")
    record, = pretty["records"]
    code = image.body(PRETTY, image.fdes[PRETTY]["end"] - PRETTY)
    require(code.hex() == record["node"]["body"], "named dispatch")
    require(code[7:29].hex() == "4889fb488b074883e814b94d000000480f43c8488d05"
            and code[33:42].hex() == "48630c884801c1ffe1", "writer rank")
    arms = table(image, relative(code, PRETTY, 29), 114)
    source = variants(ROOT / "src/node115-alt-trading-action-serialize/src/vote_global.rs")
    model = variants(HERE.parent / "RE-001-node115-alt-vote-ordering/src/action.rs")
    require([k for _, k in source] == [k for _, k in model], "enum order")
    names = [label or key for label, key in source]
    require(len(set(names)) == 114 and names[77] == "DD" and names[113] == "ttt", "variants")
    require(arms == [PRETTY + record["slots"][k][0] for k in names], "writer slots")
    return names, arms


def trace(ops, symbols, start):
    """Collect reachable external comparisons and non-stack memory operand sizes and offsets."""
    todo, seen, calls, accesses = [start], set(), [], []
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        ins = ops[pc]
        end = pc + ins.size
        if ins.mnemonic in ("ret", "ud2"):
            continue
        if ins.group(cs.CS_GRP_JUMP):
            require(ins.operands[0].type == x.X86_OP_IMM, "nested indirect jump")
            dest = ins.operands[0].imm
            if dest in ops:
                todo.append(dest)
            else:
                require(ins.mnemonic == "jmp", "conditional exit")
                calls.append(symbols[end])
            if ins.mnemonic == "jmp":
                continue
        elif ins.mnemonic == "call":
            calls.append(symbols[end])
        elif ins.mnemonic not in ("lea", "nop"):
            for op in ins.operands:
                if op.type == x.X86_OP_MEM and op.mem.base not in (x.X86_REG_RIP, x.X86_REG_RSP):
                    accesses.append((op.mem.disp, op.size))
        todo.append(end)
    return tuple(sorted(calls)), tuple(sorted(accesses))


def paths(image, addr, obj, entries):
    raw, refs = obj
    code = bytes.fromhex(raw)
    node = image.body(addr, image.fdes[addr]["end"] - addr)
    mask = V["fields"](code, refs)
    require(len(code) == len(node) and all(i in mask or a == b for i, (a, b) in
            enumerate(zip(code, node, strict=True))), "order bytes")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ops = {i.address: i for i in decoder.disasm(node, addr)}
    require(sum(i.size for i in ops.values()) == len(node), "decode")
    ends = {i.address+i.size: i for i in ops.values()}
    symbols = {}
    for off, kind, _, name in refs:
        ins = ends[addr + off + 4]
        dest = relative(node, addr, off)
        if kind == 2:
            require(off == 0x41 and ins.mnemonic == "lea", "table operand")
            continue
        require(ins.mnemonic in ("call", "jmp"), "external edge")
        if kind == 4:
            require(ins.bytes[0] in (0xe8, 0xe9) and dest in image.fdes, "method destination")
        else:
            require(kind == 9 and dest == 0x64DFB50 and name == "memcmp", "memcmp")
        symbols[addr + off + 4] = name
    require(len(symbols) == 39, "comparisons")
    # Both operands map words below 20 to 77 and subtract 20 otherwise.
    left, right = ("rdi", "rsi") if addr == ORDER else ("rsi", "rdi")
    require(ops[addr+8].op_str == f"rcx, qword ptr [{left}]" and
            ops[addr+0x18].op_str == f"rdx, qword ptr [{right}]" and
            [ops[addr+i].op_str for i in (11, 15, 20, 27, 31)] ==
            ["rcx, 0x14", "eax, 0x4d", "rcx, rax", "rdx, 0x14", "rdx, rax"] and
            [ops[addr+i].mnemonic for i in (11, 15, 20, 27, 31)] ==
            ["sub", "mov", "cmovb", "sub", "cmovb"], "rank loads")
    arms = table(image, relative(node, addr, 0x41), 113)
    require(arms == [addr + off for off in entries], "compiled table")
    # Equal ranks above 112 bypass the table with EAX already cleared.
    require(ops[addr+0x32].op_str == "eax, eax" and ops[addr+0x34].op_str == "rcx, 0x70"
            and ops[addr+0x38].mnemonic == "ja", "last rank")
    arms.append(ops[addr+0x38].operands[0].imm)
    pc = arms[-1]
    for mnemonic in ("add", "pop", "pop", "pop", "pop", "ret"):
        require(ops[pc].mnemonic == mnemonic, "unit exit")
        pc += ops[pc].size
    return arms, [trace(ops, symbols, pc) for pc in arms]


def audit(image, probe):
    names, writer = named(image)
    ordering = prior("RE-001-node115-alt-vote-ordering/records.json")
    fn, = [r["function"] for r in ordering["records"] if r["start"] == ORDER]
    cmp = ordering["functions"][fn]["relocations"][0]["constant"]["switch"]
    closure = prior("RE-001-agent-vote-57d5580/census.json")["records"][0]["switch"]["arms"]
    method, = [v for k, v in probe["helpers"].items() if "VoteGlobalAction" in k and "Ord3cmp" in k]
    ordered, baseline = paths(image, ORDER, method, cmp)
    first, left = paths(image, FIRST, probe["nested"]["comparator"], closure)
    second, right = paths(image, SECOND, probe["nested"]["comparator"], closure)
    require(left == right == baseline and baseline[113] == ((), ()), "variant comparisons")
    ids = {}
    rows = ["rank\tkey\tpretty\torder\tdeque_a\tdeque_b\tgroup\ttransfers\tmemory_operands"]
    for rank, (key, *arms) in enumerate(zip(names, writer, ordered, first, second, strict=True)):
        group = ids.setdefault(baseline[rank], len(ids))
        rows.append("\t".join(map(str, [rank, key, *map(hex, arms), group, *map(len, baseline[rank])])))
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    image = V["uc"].load_target()
    V["imports"](image)
    result = audit(image, json.loads((HERE / "ordered.json").read_bytes()))
    path = HERE / "order.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(result)
    require(result == path.read_text(), "stored comparison")
    print(V["SHA"], "114 ranks, groups", len({l.split("\t")[6] for l in result.splitlines()[1:]}))
