"""Check the straight-line result writes at 0x2db1cb0 with symbolic inputs."""

import capstone as cs

# Half-open instruction ranges relative to entry. Split at conditional branches
# and joins. The empty tree keeps its pointer live, the other tree paths reload.
PATHS = {
    "ring miss": [(0x166, 0x18a)],
    "tree save": [(0x234, 0x238), (0x245, 0x24a)],
    "occupied": [(0x2df, 0x2fd), (0x34f, 0x352)],
    "empty": [(0x234, 0x238), (0x2ff, 0x352)],
    "vacant": [(0x364, 0x369), (0x302, 0x352)],
}


def writes(instructions, path, check):
    values = {r: r for r in ("rsp", "r15", "r13", "rdx", "rbp")}
    if path in ("tree save", "empty"):
        values["r15"] = "map"
    stack = {0: "out", 8: "key", 16: ("address", "map", 8), 60: "padding"}
    stores = []

    def read(x, op):
        if op.type == cs.CS_OP_IMM:
            return op.imm
        if op.type == cs.CS_OP_REG:
            return values[x.reg_name(op.reg)]
        area, offset = address(x, op)
        if x.mnemonic == "lea":
            return ("address", area, offset)
        if area == "rsp":
            check(op.size == (4 if offset in (56, 60) else 8), "stack read width")
            return stack[offset]
        check(area == "key" and offset >= 0 and offset + op.size <= 20, "key bounds")
        return ("key", offset, op.size)

    def address(x, op):
        check(op.type == cs.CS_OP_MEM and not op.mem.index and not op.mem.segment, "base address")
        return values[x.reg_name(op.mem.base)], op.mem.disp

    for start, end in PATHS[path]:
        pos = start
        while pos < end:
            x = instructions[pos]
            pos += x.size
            check(x.mnemonic in ("mov", "movups", "lea", "xor", "xorps"), "write sequence")
            dest, src = x.operands
            if x.mnemonic in ("xor", "xorps"):
                check(src.type == dest.type == cs.CS_OP_REG and dest.reg == src.reg, "zero register")
                value = 0
            else:
                value = read(x, src)
            if dest.type == cs.CS_OP_REG:
                reg = x.reg_name(dest.reg)
                if dest.size == 4:
                    # A 32-bit write clears the upper half. The only widening
                    # reads in these blocks are the zero/one tag and null root.
                    wide = {"eax": "rax", "ecx": "rcx", "edx": "rdx", "r13d": "r13"}[reg]
                    values.pop(wide, None)
                    if value in (0, 1):
                        values[wide] = value
                elif dest.size == 8:
                    alias = {"rax": "eax", "rcx": "ecx", "rdx": "edx"}.get(reg)
                    values.pop(alias, None)
                values[reg] = value
            else:
                area, offset = address(x, dest)
                check(area in ("rsp", "out"), "store base")
                stores.append((area, offset, dest.size, value))
                if area == "rsp":
                    stack[offset] = value
        check(pos == end, "path endpoint")
    return stores


def verify(raw, native, residual, decode, check):
    check(len(raw) == len(native) == 984, "lookup size")
    covered = {i for ranges in PATHS.values() for a, b in ranges for i in range(a, b)}
    check(len(residual) == 35 and set(residual) <= covered, "lookup outside result writes")
    arms = []
    for code in (raw, native):
        stream = {x.address: x for x in decode(code, 0)}
        for pc, dest in [(0x18a, 0x352), (0x23f, 0x2ff), (0x2cc, 0x364),
                         (0x2bc, 0x2df), (0x2fd, 0x34f), (0x369, 0x302)]:
            x = stream[pc]
            check(x.group(cs.CS_GRP_JUMP) and x.operands[0].imm == dest, "result branch")
        check(all(not (covered & set(range(x.address, x.address+x.size)))
                  for x in stream.values() if x.group(cs.CS_GRP_JUMP)), "branch inside block")
        arms.append({p: writes(stream, p, check) for p in PATHS})
    check(arms[0] == arms[1], "lookup write mismatch")
    check(arms[0]["tree save"] == [("rsp", 16, 8, ("address", "map", 8))], "pointer spill")
    check(arms[0]["occupied"][-1] == ("out", 0, 8, 1), "occupied tag")
    for p in ("empty", "vacant"):
        check(arms[0][p][-1] == ("out", 0, 8, 0), "vacant tag")
    print("Entry writes", arms[0])
    print("Entry bytes", raw.hex(), native.hex())
    for path, index in [("ring miss", 0x174), ("occupied", 0x2e6), ("vacant", 0x335)]:
        bad = bytearray(raw)
        bad[index] ^= 1
        stream = {x.address: x for x in decode(bytes(bad), 0)}
        check(writes(stream, path, check) != arms[1][path], "accepted shifted store")
        print("Rejected shifted store", path, hex(index))
