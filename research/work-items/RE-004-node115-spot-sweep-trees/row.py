"""Static def-use check for the first collected account/key pair."""
import capstone as cs


def first_row(code, decode, check):
    # Inputs at successful malloc fallthrough. Pointers carry distinct
    # allocation names. Each input byte has its own identity.
    regs = {"rax": ("heap", 0), "rsp": ("stack", 0), "r15": ("capacity", 0)}
    stores = []
    for ins in decode(code[0xb9:0xda], 0xb9):
        check(ins.mnemonic in ("mov", "movups", "lea") and not ins.eflags, "copy form")
        dst, src = ins.operands

        def key(op):
            check(not op.mem.index and not op.mem.segment, "address form")
            area, offset = regs[ins.reg_name(op.mem.base)]
            return area, offset + op.mem.disp

        if src.type == cs.CS_OP_REG:
            value = regs[ins.reg_name(src.reg)]
        else:
            check(src.type == cs.CS_OP_MEM, "memory source")
            area, offset = key(src)
            if ins.mnemonic == "lea":
                value = area, offset
            else:
                check(area == "stack" and src.size == 16, "load")
                value = tuple(range(offset, offset + 16))
        if dst.type == cs.CS_OP_REG:
            check(dst.size in (8, 16), "register width")
            regs[ins.reg_name(dst.reg)] = value
        else:
            check(dst.type == cs.CS_OP_MEM, "memory destination")
            stores.append((key(dst), dst.size, value))

    check(stores == [(("heap", 16), 16, tuple(range(128, 144))),
                     (("heap", 0), 16, tuple(range(112, 128))),
                     (("stack", 8), 8, ("capacity", 0)),
                     (("stack", 16), 8, ("heap", 0))], "row or vector writes")
    return regs, stores


def verify(obj, name, code, native, metrics, decode, check, prior):
    check(len(code) == len(native) == 505 and metrics["raw_equal_bytes"] == 446, "collector extent")
    check(metrics["non_relocation_difference_offsets"] == [188, 189, *range(195, 207), 215],
          "outside copy")
    check(len(metrics["fields"]) == 11 and all(f["addend"] == -4 for f in metrics["fields"]), "fields")
    kind, addend, sym = prior.references(obj, name)[0xf5]
    check((kind, addend, sym.name) == (9, -4, "memcpy") and
          [245, "memcpy", "0x64df508"] in metrics["edges"], "memcpy binding")
    for raw in (code, native):
        ins = decode(raw, 0)
        for i in ins:
            if i.group(cs.CS_GRP_JUMP):
                check(i.operands[0].type == cs.CS_OP_IMM and not 0xb9 <= i.operands[0].imm < 0xf3,
                      "jump into copy")
        block = [i for i in ins if 0xda <= i.address <= 0xf3]
        check([(i.address, i.mnemonic) for i in block] == [
            (0xda, "mov"), (0xe3, "lea"), (0xe8, "mov"), (0xed, "mov"), (0xf0, "mov"), (0xf3, "call")
        ], "tail")
        check(all("rax" not in [i.reg_name(r) for r in i.regs_access()[0]] for i in block), "rax use")

    left, writes = first_row(code, decode, check)
    right, other = first_row(native, decode, check)
    check(left.pop("rax") == ("heap", 0) and right.pop("rax") == ("stack", 112), "rax residual")
    check(left == right and writes == other and left["rbp"] == ("heap", 0), "live state")
    print("Collector", code[0xb9:0xf3].hex(), native[0xb9:0xf3].hex(), writes)
    # Change the second load's stack displacement, then the high store's
    # destination displacement. Both copies still decode but overlap rows.
    for index in (197, 204):
        damaged = bytearray(code)
        damaged[index] ^= 1
        try:
            first_row(bytes(damaged), decode, check)
        except ValueError as err:
            check(str(err) == "row or vector writes", "corruption cause")
        else:
            raise AssertionError("accepted moved row")
    print("Rejected two copy displacements")
