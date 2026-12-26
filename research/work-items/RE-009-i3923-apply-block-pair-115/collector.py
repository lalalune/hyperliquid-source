"""Track length operands and row origins on the nonempty success path of both joins."""
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG


def check(ok, label):
    if not ok:
        raise ValueError(label)


def allocation(code):
    """Assume valid iterator ranges divisible by 40 and 24 respectively."""
    values = {}
    comparisons = None
    for i in code:
        if i.mnemonic in ("push", "nop") or i.op_str.startswith("rsp,"):
            continue
        dst, src = i.operands
        check(dst.type == X86_OP_REG, "length output")
        reg = i.reg_name(dst.reg)
        left = values.get(reg)
        if src.type == X86_OP_MEM:
            check(i.reg_name(src.mem.base) == "rsi" and not src.mem.index and src.size == 8, "iterator input")
            right = ("cursor", src.mem.disp)
        elif src.type == X86_OP_REG:
            right = values.get(i.reg_name(src.reg))
        else:
            check(src.type == X86_OP_IMM, "length operand")
            right = src.imm % (1 << 64)
        if i.mnemonic in ("mov", "movabs"):
            values[reg] = right
        elif i.mnemonic == "sub":
            check((left, right) in ((("cursor", 24), ("cursor", 8)), (("cursor", 56), ("cursor", 40))),
                  "iterator subtraction")
            values[reg] = "left_bytes" if left[1] == 24 else "right_bytes"
        elif i.mnemonic == "shr":
            check(right == 3 and left in ("left_bytes", "right_bytes"), "stride shift")
            values[reg] = left.replace("bytes", "words")
        elif i.mnemonic == "imul":
            factors = {left, right}
            if factors == {"left_words", 0xCCCCCCCCCCCCCCCD}:
                values[reg] = "left"
            else:
                check(factors == {"right_words", 0xAAAAAAAAAAAAAAAB}, "stride multiplier")
                values[reg] = "right"
        elif i.mnemonic == "cmp":
            comparisons = left, right
        elif i.mnemonic in ("cmovb", "cmovae"):
            check(comparisons == ("right", "left"), "length comparison")
            order = ("left", "right") if i.mnemonic == "cmovb" else ("right", "left")
            check((left, right) == order, "minimum selection")
            values[reg] = "minimum"
        else:
            check(i.mnemonic == "shl" and left == "minimum" and right == 6, "allocation scale")
            return i.address
    raise ValueError("missing allocation")


def trace(body):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = list(decoder.disasm(body, 0))
    check(sum(i.size for i in code) == len(body), "incomplete collector")
    scale = allocation(code)
    # The row loop is split in layout. Enter at the left cursor check, follow
    # the nonempty arm and the backward branch for a present right element.
    index = {i.address: j for j, i in enumerate(code)}
    back = next(j for j, i in enumerate(code) if i.mnemonic == "jne" and i.operands[0].imm < i.address)
    right = back - 1
    second = index[code[back].operands[0].imm]
    first = next(j for j in range(second, right) if code[j].mnemonic == "cmp" and
                 code[j+1].mnemonic == "je" and code[j+1].operands[0].imm < code[right].address)
    check(code[right].mnemonic == "cmp" and code[first-1].mnemonic == "je", "cursor guards")
    init, = [i for i in code[:second] if i.mnemonic == "lea" and i.operands[1].mem.disp == 48]
    check(any(i.mnemonic == "jmp" and i.operands[0].imm == code[first].address
              for i in code[index[init.address]+1:second]), "loop entry")
    check(code[first+1].operands[0].imm in index and code[first+1].operands[0].imm > code[first+1].address
          and code[first-1].operands[0].imm > code[back].address, "loop exits")
    out = init.reg_name(init.operands[0].reg)
    lreg, rreg = (code[j].reg_name(code[j].operands[0].reg) for j in (first, right))
    check(len({lreg, rreg, out, "rsp"}) == 4, "cursor registers")
    regs = {lreg: ("left", 0), rreg: ("right", 0), out: ("out", 48), "rsp": ("stack", 0)}
    memory = {(side, i): (side, i) for side, n in (("left", 40), ("right", 24)) for i in range(n)}
    stores = []
    for i in code[first+2:right] + code[second:first-1]:
        if i.mnemonic in ("inc", "dec", "cmp"):
            check(not any(i.reg_name(r) in regs for r in i.regs_access()[1]), "counter clobber")
            continue
        check(i.mnemonic in ("mov", "movups", "movaps", "lea", "add"), "row instruction")
        dst, src = i.operands

        def address(op):
            ptr = regs.get(i.reg_name(op.mem.base))
            check(not op.mem.index and isinstance(ptr, tuple), "row address")
            return ptr[0], ptr[1] + op.mem.disp

        if i.mnemonic == "lea":
            value = address(src)
        elif i.mnemonic == "add":
            check(src.type == X86_OP_IMM, "row increment")
            side, offset = regs[i.reg_name(dst.reg)]
            value = (side, offset + src.imm)
        elif src.type == X86_OP_MEM:
            side, offset = address(src)
            value = [memory.get((side, offset+n)) for n in range(src.size)]
            check(None not in value, "unknown row bytes")
        else:
            check(src.type == X86_OP_REG and i.reg_name(src.reg) in regs, "row register")
            value = regs[i.reg_name(src.reg)]
        if dst.type == X86_OP_REG:
            regs[i.reg_name(dst.reg)] = value
        else:
            side, offset = address(dst)
            check(side in ("out", "stack"), "row destination")
            if side == "out":
                check(isinstance(value, list) and len(value) == dst.size, "row store width")
                stores.append([i.address, offset, dst.size])
            for n in range(dst.size):
                key = (side, offset+n)
                check(side == "stack" or key not in memory, "overlapping output")
                memory[key] = value[n] if isinstance(value, list) else None
    check(regs[lreg] == ("left", 40) and regs[rreg] == ("right", 24) and regs[out] == ("out", 112),
          "cursor advances")
    check(sum(s[2] for s in stores) == 64, "row extent")
    check(all(memory.get(("out", n)) == (("left", n) if n < 40 else ("right", n-40))
              for n in range(64)), "row origins")
    return dict(size=len(body), scale=scale, left=code[first].address, right=code[right].address, stores=stores)


def compare(verify, target, funcs, catchup):
    """Follow the success call from the same join used by the failure proof."""
    start = 0x231B370 if catchup else 0x5B30C10
    join = 0x26A1E90 if catchup else 0x4E44EF0
    pc = join + 0x7e
    call = target.body(pc, 5)
    check(call[0] == 0xe8 and pc + 5 + int.from_bytes(call[1:], "little", signed=True) == start,
          "node collector call")
    (body, fields, _), = [v for k, v in funcs.items() if "9zip_equal17h" in k]
    (_, kind, add, symbol), = [r for r in fields if r[0] == 0x7f]
    check((kind, add) == (4, -4) and body[0x7e:0x83] == b"\xe8" + bytes(4)
          and "3vec16in_place_collect" in symbol, "compiler collector call")
    compiled, refs, _ = funcs[symbol]
    captured = target.body(start, target.fdes[start]["end"] - start)
    check(len(compiled) != len(captured), "recheck collector extent")
    native, model = trace(captured), trace(compiled)
    check([s[1:] for s in native["stores"]] == [s[1:] for s in model["stores"]], "store order")
    return dict(start=start, end=start+len(captured), call=pc, symbol=symbol, fields=refs,
                target_sha256=verify.digest(captured), source_sha256=verify.digest(compiled),
                target=native, compiler=model, comparison_mode="extent-mismatch"), compiled
