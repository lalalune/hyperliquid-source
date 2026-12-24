# SPDX-License-Identifier: MIT
"""Offline #115 static expression comparison. Run from repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
P = Path(__file__).resolve().parent
SRC = Path("src/node115-risk-asset-ntl-fold")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HOST, FOLD, SEARCH = 0x44868f0, 0x37c1480, 0x45547e0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    assert "host: x86_64-unknown-linux-gnu" in version
    print(version.splitlines()[0], "capstone", cs.__version__)
    objects = {}
    with TemporaryDirectory(dir="work") as temp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked",
                        "-j2", "--release", "--target-dir", temp, "--manifest-path",
                        SRC / "Cargo.toml", "-p", "recon", "--", "-Csave-temps"],
                       check=True)
        for path in Path(temp).glob("release/deps/*asset_ntl_fold*.o"):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                for sec in elf.iter_sections():
                    if not sec.name.startswith(".text."):
                        continue
                    for key in ("5sz_of17h", "16binary_search_by17h"):
                        if key not in sec.name:
                            continue
                        rel = elf.get_section_by_name(".rela" + sec.name)
                        entries = [] if rel is None else [
                            (r["r_offset"], r["r_info_type"], r["r_addend"],
                             elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name)
                            for r in rel.iter_relocations()]
                        assert key not in objects
                        objects[key] = sec.name[6:], sec.data(), entries
    (_, probe, reloc), (symbol, helper, empty) = (
        objects[k] for k in ("5sz_of17h", "16binary_search_by17h"))
    assert reloc == [(0x9e, 4, -4, symbol)] and empty == []
    print("sz_of .text+0x9e R_X86_64_PLT32 -4", symbol, "helper relocations=0")
    print("sz_of", probe.hex())
    print("binary_search_by", helper.hex())
    return probe, helper


def decode(raw, start):
    code = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in code.values()) == len(raw)
    for i in code.values():
        if i.mnemonic.startswith("j") and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in code
    return code


def target():
    with open("artifacts/node/115/hl-node", "rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
        print("node115", SHA)
        stream.seek(0)
        elf = ELFFile(stream)
        eh = elf.get_section_by_name(".eh_frame")
        text = elf.get_section_by_name(".text")
        data = eh.data()
        bodies = {}
        for addr, fde in [(HOST, 0xebcca4), (FOLD, 0xe07da4), (SEARCH, 0xed01f0)]:
            _, cie, delta, size = struct.unpack_from("<IIiI", data, fde - eh["sh_addr"])
            assert fde + 4 - cie == eh["sh_addr"] and fde + 8 + delta == addr
            stream.seek(text["sh_offset"] + addr - text["sh_addr"])
            raw = stream.read(size)
            print("FDE", hex(fde), hex(addr), size, hashlib.sha256(raw).hexdigest())
            bodies[addr] = raw
    return bodies


# Represent effective addresses relative to the chosen map. The stack has
# one tracked input key per search. Calls invalidate all volatile registers.
def add(a, b):
    if b == 0:
        return a
    if isinstance(a, int) and isinstance(b, int):
        return a + b
    return ("+", a, b)


def load(a):
    return ("load", a)


def reg(name):
    if name.startswith("e"):
        return "r" + name[1:]
    if name in ("cl", "al"):
        return "r" + name[0] + "x"
    return name.rstrip("bd") if name.startswith("r") else name


# Enumerate acyclic paths between node and key loop headers. Record
# conditions, helper inputs, return expressions and live loop variables.
def summarize(code, kind, layout=(0xf0, 0x30), key_slot=0x78):
    probe = kind == "probe"
    limit = kind == "limit"
    start, node, scan, done = {
        "probe": (4, 0x33, 0x50, 0xe3),
        "size": (0x4486de3, 0x4486e11, 0x4486e30, 0x4487162),
        "limit": (0x4487162, 0x448718c, 0x44871b0, 0x4487241),
    }[kind]
    roles = (["rcx", "rdx", "rsi", "rax", "r9", "r10", "r8", "rdi"] if probe else
             ["rax", "rcx", "r15", "rbx", "rdi", "r8", "rsi", "rdx"])
    base = load(add("state", 0x4a0)) if limit else "state"
    offset = layout[int(limit)]
    stack_key = add("sp", key_slot if limit else 0x40)
    init = {"rdi": "state", "rsi": "key"} if probe else {
        "r11": "state", "r15": "key", "rbp": 1 << 63, "r10": "delta",
        "rbx": "size", add("sp", 16): "state",
        add("sp", 24): "price"}
    if limit:
        init[stack_key] = "key"
    results = {}
    seen = set()
    for label, entry, n in [("entry", start, 0), ("node", node, 4), ("scan", scan, 8)]:
        env = dict(init, rsp="sp")
        if n:
            env.update(zip(roles[:n], ["node", "height", "key", "size" if limit else 0,
                                       "count", "span", "cursor", "index"]))
            if limit:
                env["r14"] = "price"
        todo = [(entry, env, (), None, 0)]
        while todo:
            pc, r, path, flags, steps = todo.pop()
            assert steps < 90
            if steps and pc in (node, scan):
                if not probe:
                    assert (r["r11"], r["r10"]) == ("state", "delta")
                if limit:
                    assert r["rbx"] == "size" and r["r14"] == "price"
                    r["rbx"] = 0  # compare lookup state after checking the separate live size
                out = ("node" if pc == node else "scan",
                       tuple(r[k] for k in roles[:4 if pc == node else 8]))
            elif pc == done or (probe and pc == 0xed) or (limit and pc == 0x4487272):
                if not probe:
                    assert (r["r11"], r["r10"], r["r15"]) == ("state", "delta", "key")
                if limit:
                    assert r["rbx"] == "size"
                    if pc == done:
                        assert r["r14"] == "price"
                    out = load(r["rax"]) if pc == done else 0
                else:
                    out = r["rax" if probe else "rbx"]
            else:
                out = None
            if out is not None:
                assert (label, path) not in results
                results[label, path] = out
                continue
            i = code[pc]
            seen.add(pc)
            op, args = i.mnemonic, i.operands
            nxt = pc + i.size

            def value(x, address=False):
                if x.type == cs.CS_OP_IMM:
                    return x.imm
                if x.type == cs.CS_OP_REG:
                    return r[reg(i.reg_name(x.reg))]
                m = x.mem
                a = r[i.reg_name(m.base)]
                if m.index:
                    index = r[i.reg_name(m.index)]
                    a = add(a, index if m.scale == 1 else ("*", index, m.scale))
                if a == base and offset <= m.disp <= offset + 24:
                    a = add("map", m.disp - offset)
                else:
                    a = add(a, m.disp)
                if address:
                    return a
                if (a in r and not isinstance(a, str)) or a == "sp":
                    return r[a]
                assert x.size == (2 if m.disp == 0xba else 8)
                return load(a)

            if op == "call":
                assert (probe and pc == 0x9d) or (not probe and value(args[0]) == SEARCH)
                assert r["rdi"] == "map" and r.get(r["rsi"]) == "key"
                for k in "rax rcx rdx rsi rdi r8 r9 r10 r11".split():
                    r.pop(k, None)
                r.update(rax="tag", rdx="logical")
                flags = None
            elif op == "jmp":
                nxt = value(args[0])
            elif op.startswith("j"):
                cond, positive = flags
                assert op in positive, (hex(pc), flags)
                todo.append((value(args[0]), r.copy(), path + ((cond, positive[op]),),
                             flags, steps + 1))
                path += ((cond, not positive[op]),)
            elif op != "nop":
                dst = args[0]
                k = reg(i.reg_name(dst.reg)) if dst.type == cs.CS_OP_REG else value(dst, True)
                b = value(args[1], op == "lea") if len(args) > 1 and op != "xor" else None
                if op in ("mov", "movzx", "lea"):
                    r[k] = b
                elif op == "xor":
                    assert dst.reg == args[1].reg
                    r[k], flags = 0, None
                elif op == "neg":
                    flags = (("eq", r[k], 1 << 63), {"jno": False})
                    r[k] = ("neg", r[k])
                elif op in ("cmp", "test"):
                    a = r[k]
                    if op == "test":
                        assert a == b or b == 1
                        a, b = (a if a == b else ("bit0", a)), 0
                    consumer = code[nxt]
                    while consumer.mnemonic == "mov":
                        consumer = code[consumer.address + consumer.size]
                    if op == "cmp" and consumer.mnemonic in ("jae", "cmovae"):
                        flags = (("ge", a, b), {"jae": True})
                    else:
                        flags = (("eq", a, b), {"je": True, "jne": False})
                elif op == "cmovae":
                    assert flags[0][0] == "ge"
                    r[k] = ("if", flags[0], b, r[k])
                elif op == "seta":
                    assert flags[0][0] == "eq" and dst.size == 1
                    r[k] = ("gt", *flags[0][1:])
                elif op == "sbb":
                    assert b == 0 and dst.size == 1 and r[k] == ("gt", *flags[0][1:])
                    r[k] = ("ordering8", *flags[0][1:])
                    flags = None
                elif op in ("shl", "add", "inc", "sub"):
                    a = r[k]
                    flags = (("lt", a, b), {"jb": True}) if op == "sub" else None
                    r[k] = {"shl": lambda: ("*", a, 1 << b), "add": lambda: add(a, b),
                            "inc": lambda: add(a, 1), "sub": lambda: ("-", a, b)}[op]()
                else:
                    raise ValueError(i)
            todo.append((nxt, r, path, flags, steps + 1))
    return results, seen


def reaching(code, point, register, boundary=HOST):
    # Direct CFG, including both outcomes of every conditional jump.
    pred = {a: set() for a in code}
    for pc, i in code.items():
        if i.mnemonic.startswith("j"):
            assert i.operands[0].type == cs.CS_OP_IMM
            pred[i.operands[0].imm].add(pc)
        if i.mnemonic not in ("jmp", "ret", "ud2") and pc + i.size in code:
            pred[pc + i.size].add(pc)
    successors = {a: set() for a in code}
    for a, parents in pred.items():
        for parent in parents:
            successors[parent].add(a)
    live, queue = set(), [boundary]
    while queue:
        a = queue.pop()
        if a not in live:
            live.add(a)
            queue.extend(successors[a])
    assert point in live
    todo, visited, defs = [point], set(), set()
    while todo:
        a = todo.pop()
        if a in visited:
            continue
        visited.add(a)
        if a == boundary:
            defs.add("input")
            continue
        assert pred[a] & live, hex(a)
        for prev in pred[a] & live:
            i = code[prev]
            writes = {reg(i.reg_name(x)) for x in i.regs_access()[1]}
            if i.mnemonic == "call":
                writes.update("rax rcx rdx rdi rsi r8 r9 r10 r11".split())
            if register in writes:
                defs.add(prev)
            else:
                todo.append(prev)
    return defs


def binding(code, fold):
    for register, expected in (("r15", {0x448690b}), ("rbp", {0x4486a44}),
                               ("r11", {0x4486b31, 0x4486b77, 0x4486c40})):
        defs = reaching(code, 0x4486dd9, register)
        print("entry", register, *map(hex, sorted(defs)))
        assert defs == expected
    for addr, pattern in {
        0x448690b: "mov r15, qword ptr [rdx]",
        0x4486965: "mov qword ptr [rsp + 0x10], rsi",
        0x4486a44: "movabs rbp, 0x8000000000000000",
        0x4486d23: "jne 0x4486dd9",
        0x448728c: "mov rsi, qword ptr [rsp + 0x20]",
        0x448743b: "mov r11, qword ptr [rsp + 0x10]",
        0x4487440: "mov rsi, qword ptr [rsp + 0x20]",
        0x4487479: "lea rdx, [rsp + 0x58]",
        0x448748d: "lea rdi, [rsp + 0x40]",
        0x4486dd9: "mov qword ptr [rsp + 0x18], rcx",
        0x4486dde: "mov qword ptr [rsp + 0x78], r15",
        0x4487248: "imul rcx, rbx",
        0x4487252: "add rcx, qword ptr [rsp + 0x20]",
        0x448725d: "mov rax, qword ptr [rax]",
        0x4487269: "cmp rcx, rax",
        0x448726c: "jg 0x44874b7",
        0x4487283: "add r13, r10",
        0x4487458: "mov qword ptr [rsp + 0x30], r15",
        0x4487466: "mov qword ptr [rsp + 0x40], r11",
        0x4487488: "mov qword ptr [rsp + 0x60], r11",
        0x4487492: "call 0x37c1480",
        0x37c14a2: "mov r8, qword ptr [rdx + 8]",
        0x37c14a6: "lea rax, [r8 + 0xf0]",
        0x37c1626: "call 0x45547e0",
    }.items():
        i = (code if addr >= HOST else fold)[addr]
        assert i.mnemonic + " " + i.op_str == pattern
    state_defs = defs
    for a in state_defs:
        assert code[a].op_str == "r11, qword ptr [rsp + 0x10]"
    for register in ("r11", "r15", "rsi"):
        sites = reaching(code, 0x4487492, register, 0x4486dd9)
        print("fold input", register, *sorted(hex(x) if isinstance(x, int) else x for x in sites))
        assert sites == {
            "r11": {"input"} | {0x4486f15, 0x448715c, 0x4487209, 0x448743b},
            "r15": {"input"}, "rsi": {0x448728c, 0x4487440}
        }[register]


def compare_peer(raw):
    peer = P.parent / "RE-007-node115-asset-notional-folds"
    row = next(r for r in json.loads((peer / "records.json").read_text())["records"]
               if r["start"] == FOLD)
    off = row["source_offset"]
    source = bytes.fromhex((peer / "source.hex").read_text())[off:off + len(raw)]
    assert hashlib.sha256(source).hexdigest() == row["source_body_sha256"]
    diff = [i for i, (x, y) in enumerate(zip(source, raw)) if x != y]
    fields = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + r["width"])}
    assert diff == row["raw_difference_offsets"] and set(diff) <= fields
    print("peer fold raw differences", diff, "field bytes", len(fields))


def reject(label, check):
    try:
        check()
    except AssertionError:
        print("rejected", label)
        return
    raise AssertionError("accepted " + label)


def main():
    bodies = target()
    probe, helper = build()
    assert helper == bodies[SEARCH]
    print("helper raw equal", len(helper))
    compare_peer(bodies[FOLD])
    code = decode(bodies[HOST], HOST)
    fold = decode(bodies[FOLD], FOLD)
    binding(code, fold)
    ref, used = summarize(decode(probe, 0), "probe")
    assert len(ref) == 12
    print("probe", len(used), "instructions", len(ref), "summaries")
    for key, out in sorted(ref.items(), key=str):
        print(key, "=>", out)
    for name in ["size", "limit"]:
        result, used = summarize(code, name)
        assert result == ref
        print(name, len(used), "instructions", sum(code[a].size for a in used),
              "bytes", len(result), "summaries matched")
    reject("truncated object in call displacement", lambda: decode(probe[:0xa0], 0))
    reject("size bound to adjacent word", lambda: summarize(code, "size", layout=(0xf8, 0x30)))
    reject("limit bound to price spill", lambda: summarize(code, "limit", key_slot=0x18))


if __name__ == "__main__":
    main()
