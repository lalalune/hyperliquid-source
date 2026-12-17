"""RE-012. Static branch and ownership check for two #115 gossip panic cleanups."""
from pathlib import Path
import argparse
import json
import re
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from bole_rate115 import load_image, SHA256
from byte_progress import require, digest
from census import object_functions
from elf_index import sections

DROP, PANIC, TABLE = 0x2aaf620, 0x2cbfc40, 0x6037cc
FREE, RESUME = 0x64df4a0, 0x63f0a50
DEC = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DEC.detail = True
REG, IMM, MEM = cs.CS_OP_REG, cs.CS_OP_IMM, cs.CS_OP_MEM
NAMES = {"al": "rax", "cl": "rcx", "eax": "rax", "ecx": "rcx", "edx": "rdx",
         "ebx": "rbx", "esi": "rsi"}
OBJECT, EXCEPTION = 0x100000000, 0x200000000
# Widths, capacities and pointer sentinels are distinct to detect swapped fields.
POINTERS = (0x300000000, 0x400000000)
CAPS = (37, 101)


def read(im, va, size):
    off = im.offset(va)
    return im.blob[off:off + size]


def decode(raw, start):
    code = {i.address: i for i in DEC.disasm(raw, start)}
    require(sum(i.size for i in code.values()) == len(raw), "incomplete decode")
    return code


def rip(ins):
    return ins.address + ins.size + ins.disp


def signed_table(im, va, count):
    return [va + n for n in struct.unpack(f"<{count}i", read(im, va, count * 4))]


def variant(im, code, pc):
    """Follow shared tails up to the first Debug name pointer and length."""
    address = None
    for _ in range(30):
        i = code[pc]
        if i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip"):
            address = rip(i)
        if address and i.mnemonic == "mov" and i.op_str.startswith("edx, ") and i.operands[1].type == IMM:
            return hex(address), read(im, address, i.operands[1].imm).decode("ascii")
        if i.mnemonic == "jmp" and i.operands[0].type == IMM:
            pc = i.operands[0].imm
        else:
            require(i.mnemonic not in ("call", "jmp", "ret"), "missing Debug name")
            pc += i.size
    raise ValueError("unterminated name")


def inventory(im, debug, display, typename, count):
    arms = signed_table(im, debug, count)
    formats = signed_table(im, display, count)
    code = {}
    for table, addresses in ((debug, arms), (display, formats)):
        start, end = im.fde(addresses[0])
        body = decode(read(im, start, end-start), start)
        require(all(a in body for a in addresses), "landing outside instructions")
        require(any(i.mnemonic == "lea" and rip(i) == table for i in body.values()), "table base")
        if table == debug:
            code = body
    enum = (HERE / "error.rs").read_text().split("pub enum " + typename + " {")[1].split("\n}")[0]
    expected = re.findall(r"^    (\w+)", enum, re.M)
    rows = []
    for tag, (pc, fmt) in enumerate(zip(arms, formats)):
        va, name = variant(im, code, pc)
        rows.append(dict(tag=tag, name=name, literal=va, debug=hex(pc), display=hex(fmt)))
    require([row["name"] for row in rows] == expected, "Rust variant order")
    return rows


def trace(code, pc, table, tag, mask, landing, calls):
    """Interpret only the bounded cleanup blocks. Calls are terminal or allocator records."""
    regs = {"rbx": OBJECT, "rax": EXCEPTION} if landing else {"rdi": OBJECT}
    memory = {(OBJECT, 1): tag}
    for j, (ptr, capacity) in enumerate(zip(POINTERS, CAPS)):
        base = OBJECT + 8 + 24 * j
        memory[base, 8] = capacity if mask & (1 << j) else 0
        memory[base+8, 8] = ptr
    frees = []
    visited = set()
    zero = carry = None

    def reg(index):
        if not index:
            return 0
        name = ins.reg_name(index)
        return regs[NAMES.get(name, name)]

    def addr(op):
        m = op.mem
        if ins.reg_name(m.base) == "rip":
            return rip(ins)
        return reg(m.base) + reg(m.index) * m.scale + m.disp

    def value(op):
        if op.type == IMM:
            return op.imm
        if op.type == REG:
            return reg(op.reg) & ((1 << (8 * op.size)) - 1)
        return memory[addr(op), op.size]

    while pc not in visited:
        visited.add(pc)
        ins = code[pc]
        op, args = ins.mnemonic, ins.operands
        pc += ins.size
        if op in ("push", "pop") or (op == "add" and ins.op_str.startswith("rsp,")):
            continue  # stack balance is not part of the ownership comparison
        if op == "ret":
            require(not landing, "unexpected return")
            return frees, visited
        if op in ("mov", "movzx", "movsxd", "lea", "add", "xor", "cmovae"):
            name = ins.reg_name(args[0].reg)
            out = NAMES.get(name, name)
            if op == "cmovae" and carry:
                continue
            if op == "lea":
                result = addr(args[1])
            elif op == "movsxd":
                require(ins.op_str == "rcx, dword ptr [rdx + rcx*4]", "unexpected table access")
                require(0 <= regs["rcx"] < len(table), "index")
                result = table[regs["rcx"]] - regs["rdx"]
            elif op == "xor":
                require(args[0].reg == args[1].reg, "nonzero xor")
                result = 0
            else:
                result = value(args[1])
                if op == "add":
                    result += value(args[0])
            regs[out] = result & ((1 << (args[0].size * 8)) - 1)
            continue
        if op in ("cmp", "test", "bt"):
            a, b = map(value, args)
            if op == "cmp":
                zero, carry = a == b, a < b
            elif op == "test":
                zero, carry = not (a & b), False
            else:
                carry = bool(a & (1 << (b % (args[0].size * 8))))
            continue
        if op in ("ja", "jae", "je", "jne"):
            if {"ja": not carry and not zero, "jae": not carry, "je": zero, "jne": not zero}[op]:
                pc = value(args[0])
            continue
        if op == "jmp" and args[0].type != MEM:
            pc = value(args[0])
            continue
        require(op in ("call", "jmp"), f"unexpected instruction at {ins.address:#x}")
        dst = calls.get(ins.address, addr(args[0]) if args[0].type == MEM else value(args[0]))
        if dst == RESUME:
            require(landing and regs["rdi"] == EXCEPTION, "wrong unwind argument")
            return frees, visited
        require(dst == FREE and regs["rdx"] == 0, "unexpected deallocation target or flags")
        frees.append((regs["rdi"], regs["rsi"]))
        if op == "jmp":
            require(not landing, "unexpected tail transfer")
            return frees, visited
        regs = {k: v for k, v in regs.items() if k in ("rbx", "r14")}
    raise ValueError("cycle in cleanup")


def rebuilt(obj):
    [(names, body, relocs)] = [item for item in object_functions(obj)
                               if "non_validator_gossip_error" in item[0]]
    require(relocs == [(18, 9, -4), (30, 2, -4), (37, 2, -4), (48, 9, -4),
                       (88, 2, -4), (123, 9, -4), (131, 4, -4), (167, 9, -4)], "source relocation list")
    secs = sections(obj)

    def section(name):
        [sec] = [s for s in secs if s["name"] == name]
        return obj[sec["offset"]:sec["offset"] + sec["size"]]

    strings = section(".strtab")
    symbols = []
    for idx, _, _, ndx, val, _ in struct.iter_unpack("<IBBHQQ", section(".symtab")):
        sy = strings[idx:strings.index(b"\0", idx)].decode()
        symbols.append((sy or secs[ndx]["name"], val))
    suffix = ".unlikely.non_validator_gossip_error"
    refs = {}
    for off, info, add in struct.iter_unpack("<QQq", section(".rela.text" + suffix)):
        refs[off] = symbols[info >> 32][0]
    require("NodeError" in refs[18] and "Display" in refs[18] and "panic_fmt" in refs[48], "panic")
    require(refs[88] == ".rodata" + suffix and refs[131] == "_Unwind_Resume", "table or PLT")
    require(refs[123] == refs[167] == "_rjem_sdallocx", "allocator binding")
    table = []
    for off, info, add in struct.iter_unpack("<QQq", section(".rela.rodata" + suffix)):
        require(info & 0xffffffff == 2 and symbols[info >> 32] == (".text" + suffix, 0), "table relocation")
        require(off == len(table) * 4, "table stride")
        table.append(add - off)
    require(len(table) == 20, "source table")
    return body, table, refs


def verify(im, obj):
    body, source_table, refs = rebuilt(obj)
    outer = inventory(im, 0x9287d4, 0x92882c, "NodeError", 22)
    nested = inventory(im, 0x938e30, 0x939df0, "ConsensusError", 46)
    require(outer[3]["debug"] == "0x564a8e6" and outer[3]["display"] == "0x564af94", "consensus arms")
    fdes, bodies = [], {}
    for start in (DROP, 0x2af6530, PANIC, 0x564a710, 0x564ad60, 0x5a2c270,
                  0x5a2ee40, 0x5aa86a0, 0x4f0df50, 0x635de30):
        _, end = im.exact_fde(start)
        raw = read(im, start, end-start)
        bodies[start] = raw
        fdes.append(dict(start=hex(start), end=hex(end), va_file_offset=im.offset(start), sha256=digest(raw)))
    edges = {}
    for pc, dst in [(0x2af656c, DROP), (0x2aaf644, TABLE), (0x564a940, 0x5a2c270),
                    (0x564afa3, 0x5a2ee40), (0x5a2ee43, 0x64ebf90), (0x564ad9a, 0x4f0df50),
                    (0x5aa88bd, 0x4f0df50), (0x5aa8d79, 0x4f0df50), (0x5aa8ec1, 0x4f0df50),
                    (0x5aa88dd, 0x43b0cd), (0x5aa8d8c, 0x44dcc3), (0x5aa8ed4, 0x4433fa)]:
        ins = next(DEC.disasm(read(im, pc, 15), pc))
        require((ins.operands[0].imm if ins.mnemonic == "call" else rip(ins)) == dst, hex(pc))
        edges[hex(pc)] = dict(raw=ins.bytes.hex(), destination=hex(dst))
    require(im.relative()[0x64ebf90] == 0x5aa86a0 and im.relative()[FREE] == 0x635de30, "GOT")
    for va, literal in [(0x43b0cd, b'\x22Proposer equivocation\nknown_block=\xc0\x0b\nnew_block=\xc0\0'),
                        (0x44dcc3, b'\x13RPC request error: \xc0\0'),
                        (0x4433fa, b'\x14RPC ask_peer error: \xc0\0')]:
        require(read(im, va, len(literal)) == literal, "formatter template")
    # Recover each of the six outer String-bearing formatting arms.
    formats = {
        0: (0x564ad87, 0x564ad9a, 0x564adad, 0x431d68, b"\x0eGossip error: \xc0\0"),
        1: (0x564afea, 0x564affd, 0x564b010, 0x4450ac, b"\x12Gossip RPC error: \xc0\0"),
        16: (0x564adc4, 0x564add7, 0x564adea, 0x43f5a9, b"\x14Evm Kvs read error: \xc0\0"),
        17: (0x564b027, 0x564b03a, 0x564b04d, 0x449260, b"\x15Evm Kvs write error: \xc0\0"),
        18: (0x564b12d, 0x564b140, 0x564b153, 0x4450ea, b"\x15Missing config file: \xc0\0"),
        19: (0x564b1a4, 0x564b1c0, 0x564b1e2, 0x44bf5f, b"\x15Invalid config file (\xc0\x03): \xc0\0"),
    }
    for tag, (arm, helper, site, va, literal) in formats.items():
        require(outer[tag]["display"] == hex(arm), "outer formatter index")
        for pc, destination in [(helper, 0x4f0df50), (site, va)]:
            ins = next(DEC.disasm(read(im, pc, 15), pc))
            require(ins.mnemonic == "lea" and rip(ins) == destination, "outer formatter destination")
            edges[hex(pc)] = dict(raw=ins.bytes.hex(), destination=hex(destination))
        require(read(im, va, len(literal)) == literal, "outer formatter template")
        outer[tag]["template"] = literal.hex()
    require([nested[i]["display"] for i in (16, 19, 32)] == ["0x5aa88a2", "0x5aa8eb1", "0x5aa8d69"],
            "owned variant dispatch")
    require(tuple(im.location(0x644e428, im.relative())) == ("node/src/startup.rs", 355, 17), "panic site")
    require(bodies[PANIC][52:54] == body[52:54] == b"\x0f\x0b", "landing pad start")
    native_table = signed_table(im, TABLE, 20)
    require(len(body) == 187 and len(bodies[PANIC]) == 197 and len(bodies[DROP]) == 213, "extents")
    cases = [
        (decode(bodies[DROP], DROP), DROP, native_table, False, {}),
        (decode(bodies[PANIC], PANIC), PANIC+54, [], True, {}),
        (decode(body, 0), 54, source_table, True, {121: FREE, 130: RESUME, 165: FREE}),
    ]
    # Raw 49 would encode outer index 3 even though Consensus uses 0..45.
    # Raw 68 is the successful result. Neither is an owned error value.
    labels = {i: "Consensus." + row["name"] for i, row in enumerate(nested)}
    labels.update({46+i: row["name"] for i, row in enumerate(outer) if i != 3})
    two = {"InvalidConfigFln", "Consensus.Equivocation"}
    one = {"Gossip", "GossipRpc", "EvmKvsRead", "EvmKvsWrite", "MissingConfigFln",
           "Consensus.RpcPeer", "Consensus.RpcRequest"}
    coverage = [set() for _ in cases]
    paths = []
    for tag, name in labels.items():
        count = 2 if name in two else int(name in one)
        for mask in range(4):
            expected = [(POINTERS[j], CAPS[j]) for j in range(count) if mask & (1 << j)]
            for index, (code, start, table, landing, calls) in enumerate(cases):
                freed, visited = trace(code, start, table, tag, mask, landing, calls)
                require(freed == expected, f"case {index} tag={tag} mask={mask} {name} releases {freed}")
                coverage[index].update(visited)
            paths.append([tag, mask, *[CAPS.index(n) for _, n in expected]])
    for reachable, (code, start, *_) in zip(coverage, cases):
        require(reachable == {a for a in code if a >= start}, "unvisited cleanup instructions")
    controls = []
    for pc, mask_bit, tag in [(0x2cbfc99, 0, 46), (0x2cbfc99, 1, 47), (0x2cbfc99, 2, 48),
                             (0x2cbfc99, 16, 62), (0x2cbfc99, 17, 63), (0x2cbfc99, 18, 64),
                             (0x2cbfc99, 19, 65), (0x2cbfcf4, 0, 32), (0x2cbfcf9, 0, 19),
                             (0x2cbfcfe, 0, 16), (0x2cbfce7, 0, 65)]:
        orig = cases[1][0][pc]
        altered = bytearray(bodies[PANIC])
        field = orig.disp_offset if orig.mnemonic == "call" else orig.imm_offset
        altered[pc - PANIC + field + mask_bit//8] ^= 1 << (mask_bit % 8)
        expected, _ = trace(cases[1][0], PANIC+54, [], tag, 3, True, {})
        try:
            got, _ = trace(decode(altered, PANIC), PANIC+54, [], tag, 3, True, {})
        except ValueError:
            got = None
        require(got != expected, "undetected wrong release")
        controls.append([hex(pc), mask_bit, tag])
    for index in range(20):
        table = native_table.copy()
        tag = 16 if index == 3 else 46 + index
        table[index] = 0x2aaf6ed if table[index] != 0x2aaf6ed else 0x2aaf654
        normal = trace(cases[0][0], DROP, native_table, tag, 3, False, {})[0]
        changed = trace(cases[0][0], DROP, table, tag, 3, False, {})[0]
        require(normal != changed, "undetected drop-table change")
    return dict(sha256=SHA256, fdes=fdes, edges=edges, outer=outer, nested=nested,
                native_drop_table=list(map(hex, native_table)), source_drop_table=source_table,
                native_drop=bodies[DROP].hex(), native_panic=bodies[PANIC].hex(), source_panic=body.hex(),
                source_relocations=refs, source_object=digest(obj), tags=len(labels), cases=len(paths),
                release_cases=paths, instructions=list(map(len, coverage)), mutations=controls,
                table_mutations=20, identity=False, raw_differences=[
                    i for i in range(max(len(body), len(bodies[PANIC])))
                    if body[i:i+1] != bodies[PANIC][i:i+1]])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    first, second = [p.read_bytes() for p in args.objects]
    require(first == second and not args.objects[0].samefile(args.objects[1]), "two-build equality")
    data = verify(load_image(), first)
    output = json.dumps(data, indent=2, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if args.write:
        path.write_text(output)
    require(path.read_text() == output, "retained evidence differs")
    print("node #115", SHA256)
    print("two equal objects", digest(first), "native panic 197 B, rebuilt 187 B, no byte credit")
    print(data["tags"], "tags,", data["cases"], "cases per body, cleanup instructions", data["instructions"])
    print(len(data["mutations"]) + data["table_mutations"], "corruption controls passed")
