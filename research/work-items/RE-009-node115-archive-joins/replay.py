"""Compare a fresh #115 export without treating compiler-generated IDs as symbols."""
import json
import re

import capstone as cs


def symbol_name(value):
    value = re.sub(r"17h[0-9a-f]{16}E", "17hE", value)
    value = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", value)
    return re.sub(r"\.llvm\.[0-9]+$", ".llvm", value)


def open_body(value):
    # Only for the already failed, length-mismatched linked excerpts.
    # Their absolute location changes. Keep all internal branch displacements.
    raw = bytearray.fromhex(value)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    total = 0
    for ins in decoder.disasm(bytes(raw), 0):
        total += ins.size
        if ins.bytes[0] in (0xe8, 0xe9) and ins.size == 5:
            if 0 <= ins.operands[0].imm < len(raw):
                continue
        elif not (ins.disp_offset == ins.size - 4 and any(
            op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
            for op in ins.operands
        )):
            continue
        end = ins.address + ins.size
        raw[end - 4:end] = bytes(4)
    if total != len(raw):
        raise ValueError("incomplete disassembly of open excerpt")
    return bytes(raw)


def verify_export(path, fresh):
    saved = path.read_text(encoding="utf-8")
    if saved == fresh:
        return
    if path.name != "records.json":
        raise ValueError(path.name)

    def visit(a, b, where=()):
        if type(a) is type(b):
            if type(a) is dict and a.keys() == b.keys():
                for key in a:
                    if key == "linked_hex" and where[0] in ("unmatched", "spawns"):
                        if (len(a[key]) == len(a["target_hex"]) or
                                open_body(a[key]) != open_body(b[key])):
                            raise ValueError(f"changed open body at {where}")
                    else:
                        visit(a[key], b[key], where + (key,))
                return
            if type(a) is list and len(a) == len(b):
                for i, (x, y) in enumerate(zip(a, b, strict=True)):
                    visit(x, y, where + (i,))
                return
            if type(a) is str and where[-1] == "symbol" and symbol_name(a) == symbol_name(b):
                return
            if a == b:
                return
        raise ValueError(f"changed comparison at {where}")

    visit(json.loads(saved), json.loads(fresh))
    print(path.parent.name, "retained bytes and compared fields verified across builds")
