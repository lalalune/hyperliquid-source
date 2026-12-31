"""RE-009. Resolve EVM restore destinations, publication and height encoding."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, require, sha, signed

RESTORE, HEIGHT, DECIMAL = 0x44681e0, 0x422f320, 0x4301950
STRING, SLICE, STATIC = 0x43cd590, 0x1699c10, 0x46dd7f0
NAME = b"cp_checkpoint_height"
PAIRS = b"".join(f"{n:02}".encode() for n in range(100))
LITERALS = {0x7d2284: NAME, 0x4659e5: b"rmp", 0x465a30: b"copy_file",
            0x43aa84: b"\xc0\x01/\xc0\0", 0x434739: b"\xc0\x0b/checkpoint\0",
            0x44f3c9: b"\xc0\x0f/lt_hashes.json\0", 0x7c9625: PAIRS}
CALLS = {
    0x434bb4f: RESTORE, 0x3915ed5: RESTORE, 0x4468482: 0x1696b90, 0x4468505: 0x1696b90,
    0x446878f: HEIGHT, 0x422f424: 0x159fca0, 0x422f473: 0x3d517e0,
    0x422f4cf: DECIMAL, 0x1505ee6: 0x15612a0,
}
SLOTS = {
    0x64e0a18: (0x15028f0, [0x4468379, 0x44684dc, 0x4468700]),
    0x64e0950: (0x1500d20, [0x4468494, 0x44685a6, 0x1505a69, 0x1505e04]),
    0x64e09e0: (0x1505a50, [0x446851e]), 0x64e0a58: (0x1505de0, [0x446860a]),
    0x64df6a0: (0x1680c30, [0x44688a0, 0x446890a, 0x4468974]),
    0x64e09e8: (0x15024a0, [0x1505b37, 0x422f532]),
    0x64e0028: (0x15020f0, [0x422f510]), 0x64e0938: (0x5cab560, [0x422f3a9]),
    0x64df6e8: (0x141e3a0, [0x44683bc, 0x44683fd, 0x446846c, 0x4468590, 0x44685ea, 0x4468769]),
}
LEAS = {
    0x44683a8: 0x434739, 0x44683c7: STRING, 0x44683e9: 0x43aa84,
    0x446843e: SLICE, 0x446845b: 0x43aa84, 0x4468573: SLICE, 0x446857f: 0x44f3c9,
    0x44685cd: SLICE, 0x44685d9: 0x44f3c9, 0x4468731: STRING,
    0x446873d: 0x648b880, 0x4468749: STATIC, 0x4468755: 0x43aa84,
    0x422f418: 0x4659e5, 0x1505ec3: 0x465a30, 0x4468782: 0x648b890,
    0x446888f: 0x648b8c0, 0x44688f9: 0x648b8f0, 0x4468963: 0x648b920,
}
BRANCHES = {
    0x44682e9: ("je", 0x4468692), 0x4468382: ("jne", 0x446887c),
    0x44684b4: ("jne", 0x4468643), 0x44684ef: ("jne", 0x44688e6),
    0x4468527: ("je", 0x4468531), 0x44685ae: ("je", 0x446862e),
    0x4468613: ("jne", 0x4468950), 0x4468709: ("jne", 0x446887c),
    0x4468797: ("je", 0x44687a1), 0x1505a71: ("je", 0x1505a7a),
    0x422f3f3: ("je", 0x422f497), 0x422f407: ("jne", 0x422f3f0),
    0x422f42b: ("je", 0x422f497), 0x422f51c: ("jne", 0x422f53b),
    0x4301a66: ("ja", 0x4301a78),
}
FACTS = {
    0x44682ef: "mov rbp, qword ptr [r15 + 0x18]", 0x4468388: "mov qword ptr [rsp + 0x48], rbp",
    0x446842a: "mov byte ptr [rsp + 0x48], 2", 0x4468477: "mov esi, 2",
    0x44684cb: "mov rdi, r13", 0x44684ce: "mov rsi, qword ptr [rsp + 0xd8]",
    0x44684d6: "mov r8d, 1", 0x44684fa: "mov esi, 2",
    0x446852f: "call qword ptr [rcx]", 0x446879f: "call qword ptr [rcx]",
    0x446876f: "add r15, 0x18", 0x4468789: "mov rdi, r15",
    0x1505b27: "mov edi, 1", 0x1505b2c: "xor esi, esi",
    0x422f33a: "mov r12, rdi", 0x422f400: "cmp byte ptr [rcx - 2], 0x2e",
    0x422f497: "mov rbx, qword ptr [r12]", 0x422f4cc: "mov rdi, rbx",
    0x422f4d7: "mov r13, rdx", 0x422f51e: "mov rdi, r12", 0x422f521: "mov rsi, r13",
    0x422f524: "mov rdx, r15", 0x422f527: "mov rcx, r14",
    0x4301951: "mov eax, 0x14", 0x4301a62: "cmp rax, 0x14", 0x4301a6d: "sub rdx, rax",
}


def trace(image):
    slots = image.relative()
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    inventory, ins = [], {}
    for start in (RESTORE, 0x434b9f0, 0x3915d30, HEIGHT, DECIMAL, 0x1505de0, 0x1505a50,
                  0x15024a0, 0x15028f0, SLICE, STRING, STATIC):
        _, end = image.exact_fde(start)
        body = at(image, start, end-start)
        rows = list(decoder.disasm(body, start))
        require(sum(i.size for i in rows) == len(body), "partial FDE")
        inventory.append(dict(start=start, end=end, instructions=len(rows), sha256=sha(body)))
        ins.update({i.address: i for i in rows})

    def validate(va, raw):
        if va in LITERALS:
            return raw == LITERALS[va]
        i = next(decoder.disasm(raw, va), None)
        if not i or i.size != len(raw):
            return False
        if va in FACTS:
            return f"{i.mnemonic} {i.op_str}" == FACTS[va]
        if va in BRANCHES or va in CALLS:
            name, dest = BRANCHES[va] if va in BRANCHES else ("call", CALLS[va])
            return i.mnemonic == name and i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm == dest
        if i.operands[-1].type != cs.x86.X86_OP_MEM or i.operands[-1].mem.base != cs.x86.X86_REG_RIP:
            return False
        addr = va + i.size + i.disp
        if va in LEAS:
            return i.mnemonic == "lea" and addr == LEAS[va]
        if va == 0x422f4f5:
            return i.mnemonic == "call" and addr == 0x64df508 and import_name(image, addr) == "memcpy"
        return i.mnemonic == "call" and addr == indirect[va] and slots[addr] == SLOTS[addr][0]

    indirect = {site: slot for slot, (_, sites) in SLOTS.items() for site in sites}
    addresses = FACTS.keys() | CALLS.keys() | indirect.keys() | BRANCHES.keys() | LEAS.keys() | {0x422f4f5}
    observed = {}
    for va in sorted(addresses | LITERALS.keys()):
        raw = at(image, va, len(LITERALS[va])) if va in LITERALS else bytes(ins[va].bytes)
        require(validate(va, raw), f"restore fact {va:#x}")
        mutant = bytearray(raw)
        mutant[-1] ^= 1
        require(not validate(va, bytes(mutant)), f"unnoticed change at {va:#x}")
        observed[hex(va)] = raw.hex()
    require(slots[0x648b880] == 0x7d2284 and at(image, 0x648b888, 8) == struct.pack("<Q", len(NAME)), "height leaf")
    for site, line, column in [(0x648b8c0, 291, 88), (0x648b8f0, 302, 106), (0x648b920, 310, 34),
                               (0x648b890, 317, 27)]:
        require(image.location(site, slots) == ("db/src/db_home.rs", line, column), "source location")
    require(slots[0x64e2078] == 0x1696db0 and slots[0x64e0a98] == 0x1689420, "formatters")
    print(len(inventory), "complete FDE decodes,", len(observed), "rejected one-byte changes")
    return inventory, observed


def rebuild(image, directory):
    heights = [0, 2**64-1, 2**63]
    for exp in range(20):
        heights.extend([10**exp + d for d in (-1, 0, 1)])
    heights.extend(range(10001))
    fixture = (directory / "heights.log").read_bytes()
    require(fixture == b"".join(f"{n} {n}\n".encode() for n in heights), "decimal sample")
    print(len(heights), "formatter cases")
    deps = directory / "release/deps"
    stem, = [p.name for p in deps.glob("restore_height-*") if p.samefile(deps.parent/"restore-height")]
    units = []
    for f in sorted(deps.glob(stem+".restore_height.*.o")):
        raw = f.read_bytes()
        if raw.startswith(b"\x7fELF"):
            units.append(Object(raw))

    def root(needle):
        pair, = [(o, k) for o in units for k, (n, _, _) in o.functions.items() if needle in n]
        return pair

    obj, paths = root("13restore_paths17")
    display = {}
    templates = []
    for _, k, a, (name, sec, pos) in obj.edges(paths):
        if k != 2:
            continue
        require(a == -4, "path reference")
        if "Display" in name:
            display[STRING if "alloc6string" in name else SLICE] = (obj, sec)
        elif "HEIGHT_FILE" in name:
            require(obj.data[sec][8:] == struct.pack("<Q", len(NAME)), "leaf length")
            (_, _, offset, (_, section, start)), = obj.edges(sec)
            require(obj.data[section][offset+start:offset+start+len(NAME)] == NAME, "leaf bytes")
            templates.append(NAME)
        else:
            templates.append(obj.data[sec][pos:].split(b"\0", 1)[0]+b"\0")
    require(templates == [LITERALS[0x434739], LITERALS[0x43aa84], LITERALS[0x44f3c9],
                          LITERALS[0x44f3c9], NAME, LITERALS[0x43aa84], b"\xc0\x09/EvmState\0"], "paths")
    slots = image.relative()
    records, rebuilt = [], bytearray()
    for va, role, source in [(STRING, "home", display[STRING]), (SLICE, "selected", display[SLICE]),
                             (STATIC, "leaf", display[SLICE]), (DECIMAL, "decimal", root("7decimal17"))]:
        o, section = source
        symbol, code, rels = o.functions[section]
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        require(len(code) == len(target), "extent mismatch")
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        result = compare(code, target, masks)
        bindings = []
        for pos, kind, addend, (label, sec, offset) in o.edges(section):
            require(addend == -4 and kind in (2, 9), "mask")
            dest = va+pos+4+signed(target, pos)
            edge = dict(offset=pos, destination=hex(dest))
            if kind == 9:
                addr, hint = {0x64df720: (0x167fa70, "Formatter3pad"),
                              0x64df848: (0x1681e40, "panic_const_sub_overflow"),
                              0x64df520: (0x1681da0, "panic_const_add_overflow")}[dest]
                require(slots[dest] == addr and hint in label, "GOT operand")
                edge.update(symbol=label, callee=hex(addr))
            elif dest == 0x7c9625:
                require(o.data[sec][offset:offset+len(PAIRS)] == PAIRS, "digit table")
            else:
                require(dest == 0x6484180, "panic location operand")
                file, line, col = image.location(dest, slots)
                require(file.endswith("/itoa/src/lib.rs") and (line, col) == (224, 1), "itoa location")
                n, ln, column = struct.unpack_from("<QII", o.data[sec], offset+8)
                (_, _, add, (_, path, base)), = o.edges(sec)
                raw = o.data[path][base+add:base+add+n]
                require(raw.endswith(b"/itoa-1.0.11/src/lib.rs") and (ln, column) == (line, col), "source")
                edge.update(line=line, column=col, path_suffix="itoa/src/lib.rs")
            bindings.append(edge)
        if va == DECIMAL:
            outside = set(result["raw_difference_offsets"]) - {o+j for o, _, _ in rels for j in range(4)}
            require(outside == {277, 278} and code[274:280] == bytes.fromhex("4883f8157310")
                    and target[274:280] == bytes.fromhex("4883f8147710"), "unsigned bound")
        else:
            require(result["relocation_qualified"], "formatter")
            changed = bytearray(code)
            changed[0] ^= 1
            require(not compare(changed, target, masks)["relocation_qualified"], "corrupt formatter")
        records.append(dict(start=va, end=end, role=role, symbol=symbol, source_size=len(code),
                            target_hex=target.hex(), target_body_sha256=sha(target), source_offset=len(rebuilt),
                            source_body_sha256=sha(code), comparison=result, bindings=bindings, relocations=masks))
        rebuilt.extend(code)
        print(hex(va), role, result["raw_equal_bytes"], "/", len(code), result["relocation_qualified"])
    return records, rebuilt.hex()+"\n", sha(fixture)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    print(SHA256, "Capstone", cs.__version__)
    fdes, observations = trace(image)
    records, bodies, digest = rebuild(image, args.directory)
    result = dict(target_sha256=SHA256, inventory=fdes, facts=observations, records=records, fixture_sha256=digest)
    for name, data in [("records.json", json.dumps(result, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", bodies)]:
        if args.write:
            (HERE/name).write_text(data)
        require((HERE/name).read_text() == data, name)


if __name__ == "__main__":
    main()
