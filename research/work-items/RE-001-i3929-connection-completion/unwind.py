"""Static replay of clock failure cleanup in the two node #115 connection polls."""
import contextlib
import io
import struct

import capstone
import verify as prior
from slots import prove
from unwind_compare_115 import Image

# Poll, two clock call sites (specialized, shared), join, resume block,
# common cleanup panic landing, corresponding whole-task drop and +138 binding.
POLLS = (
    (0x2accee0, (0x2ace726, 0x2acd139), 0x2ad007f, 0x2ad0c10,
     0x2ad0da4, 0x2aa1640, 0x64e7270, 0x5a8c9f0),
    (0x2ad0db0, (0x2ad2744, 0x2ad1006), 0x2ad40a7, 0x2ad4c1d,
     0x2ad4dab, 0x2aa3920, 0x64e7200, 0x5a8ec60),
)
# The first two calls and intermediate drop have distinct exception routes.
PADS = {
    0x2ace726: (0x2acfc56, 0x2ad0d9e, 0x2acfff6, 0x2ad0da4),
    0x2acd139: (0x2acfce5, 0x2ad0149, 0x2ad0143, 0x2ad013d),
    0x2ad2744: (0x2ad3c7b, 0x2ad4da5, 0x2ad401e, 0x2ad4dab),
    0x2ad1006: (0x2ad3d0a, 0x2ad4171, 0x2ad416b, 0x2ad4165),
}
check = prior.check


def body(start):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    end = prior.ends[start]
    raw = prior.elf[start + prior.shift:end + prior.shift]
    ops = {op.address: op for op in decoder.disasm(raw, start)}
    check(sum(op.size for op in ops.values()) == end - start, "partial decode")
    return ops


def rip(op):
    operand, = op.operands
    check(operand.type == capstone.CS_OP_MEM and
          op.reg_name(operand.mem.base) == "rip" and not operand.mem.index, op.address)
    return op.address + op.size + operand.mem.disp


def landing(frame, call):
    rel = call.address - frame["start"]
    row, = [r for r in frame["sites"] if r[0] <= rel < r[0] + r[1]]
    check(rel + call.size <= row[0] + row[1], "split call")
    return row


def resume_symbol(image):
    plt = 0x63f0a50
    pos = image._offset(".plt", plt)
    op = next(prior.decoder.disasm(prior.elf[pos:pos + 6], plt))
    check(op.mnemonic == "jmp" and op.op_str == "qword ptr [rip + 0xfd722]", "PLT")
    table = prior.sec[".rela.plt"]
    raw = prior.elf[table["offset"]:table["offset"] + table["size"]]
    slot = plt + op.size + 0xfd722
    (info, add), = [(i, a) for p, i, a in struct.iter_unpack("<QQq", raw) if p == slot]
    names = list(image._symtab(".dynsym", ".dynstr"))
    check((info & 0xffffffff, add, names[info >> 32][0]) == (7, 0, "_Unwind_Resume"),
          "resume import")


class Path:
    """Consume the fallthrough and check the destination of every skip."""
    def __init__(self, code, frame, image, pc, panic):
        self.code, self.frame, self.image = code, frame, image
        self.pc, self.panic = pc, panic

    def take(self, mnemonic, operands=None):
        op = self.code[self.pc]
        check(op.mnemonic == mnemonic and (operands is None or op.op_str == operands),
              (hex(self.pc), mnemonic, operands, op.mnemonic, op.op_str))
        self.pc += op.size
        return op

    def cleanup(self, target, slot=None, pad=None):
        op = self.take("call", hex(target) if slot is None else None)
        if slot is not None:
            check(rip(op) == slot and self.image.slots[slot] == hex(target), "release binding")
        _, _, offset, action = landing(self.frame, op)
        dest = self.frame["start"] + offset
        check(dest == (pad or self.panic) and self.frame["filters"][action] == (-1,),
              ("cleanup landing", hex(op.address)))
        handler = self.code[dest]
        check(handler.mnemonic == "call" and rip(handler) == 0x64df4c0 and
              self.image.slots[0x64df4c0] == "0x1680cab", "panic handler")
        return op

    def guard(self, flag):
        self.take("cmp", f"byte ptr [rbx + {flag:#x}], 0")
        return self.take("je").operands[0].imm

    def release(self, field, slot, target, exit_pc=None):
        self.take("mov", f"rax, qword ptr [rbx + {field:#x}]")
        self.take("lock dec", "qword ptr [rax]")
        skip = self.take("jne").operands[0].imm
        self.take("lea", f"rdi, [rbx + {field:#x}]")
        call = self.cleanup(target, slot)
        check(skip == (exit_pc or self.pc), "nonzero decrement branch")
        return call


def enter(path, call, case, shared):
    owner, guard = case[:2]
    pad, first, second, third = PADS[call]
    path.take("mov", "edi, 1")
    op = path.take("call", "0x5c842e0")
    check(landing(path.frame, op) == (call - 5 - owner, 10, pad - owner, 0), "clock LSDA")
    field = 0x2038 if shared else 0x2f48
    path.take("mov", f"qword ptr [rbx + {field:#x}], rax")
    path.take("mov", f"dword ptr [rbx + {field + 8:#x}], edx")
    path.pc = pad
    if not shared:
        path.pc = path.take("jmp").operands[0].imm
    path.take("mov", "qword ptr [rsp + 8], rax")
    path.take("jmp", hex(guard))
    # verify.py checks every instruction, including skips, arguments and tag stores.
    for delta, target, dest in zip((17, 41, 62 if shared else 59),
                                   (case[3], case[4], case[5]), (first, second, third)):
        path.pc = guard + delta
        path.cleanup(target, pad=dest)
    if shared:
        outer, middle = ((0x40, 0x38) if owner == POLLS[0][0] else (0x28, 0x48))
        path.take("mov", f"rax, qword ptr [rsp + {outer:#x}]")
        path.take("mov", "byte ptr [rax], 2")
        path.take("mov", f"rdi, qword ptr [rsp + {middle:#x}]")
        path.cleanup(0x2a9fee0)
    else:
        path.release(0x178, 0x64e7208, 0x5a8c110)
        for n, (tmp, target) in enumerate(zip((0xf0, 0x110, 0x160, 0x228),
                                              (0x2a949b0, 0x2a95480, 0x2ac0f60, 0x2ab9750))):
            flag = 0x161 + n
            skip = path.guard(flag)
            tmp -= 0 if owner == POLLS[0][0] else 0x30
            path.take("lea", f"rdi, [rsp + {tmp:#x}]")
            path.cleanup(target)
            check(skip == path.pc, "skip to flag clear")
            path.take("mov", f"byte ptr [rbx + {flag:#x}], 0")
        path.pc = path.take("jmp").operands[0].imm


def common(path, slot, target, resume):
    path.release(0x130, 0x64e71f8, 0x5a8bae0)
    start = path.pc
    skip = path.guard(0x160)
    call = path.release(0x138, slot, target)
    check(skip == path.pc == start + 35, "guarded release")
    skip = path.guard(0x15f)
    path.take("lea", "rdi, [rbx + 0x110]")
    path.cleanup(0x2ac0710)
    check(skip == path.pc, "guard 15f")
    path.release(0x140, 0x64e7208, 0x5a8c110)
    path.take("lea", "rdi, [rbx + 0x98]")
    path.cleanup(0x2ab1370)
    skip = path.guard(0x15e)
    path.release(0x148, 0x64e7208, 0x5a8c110)
    check(skip == path.pc, "guard 15e")
    path.release(0x150, 0x64e7238, 0x5a8c320, resume)
    path.take("jmp", hex(resume))
    path.pc = resume
    path.take("mov", "byte ptr [rbx + 0x15d], 2")
    path.take("mov", "rdi, qword ptr [rsp + 8]")
    op = path.take("call", "0x63f0a50")
    check(landing(path.frame, op)[2:] == (0, 0), "resume landing")
    return call.address


def census(image, expected):
    """One exact instruction prefix; resolve the four remaining bytes per hit."""
    text = prior.sec[".text"]
    base = text["address"]
    data = image.body(base, text["size"])
    prefix = image.body(min(expected) - 29, 31)
    hits = {}
    pos = data.find(prefix)
    while pos >= 0:
        call = base + pos + 29
        disp, = struct.unpack_from("<i", data, pos + 31)
        slot = call + 6 + disp
        hits[call] = (slot, image.slots.get(slot))
        pos = data.find(prefix, pos + 1)
    check(hits == expected, "release census")
    for pc, (slot, target) in sorted(hits.items()):
        print(f"release {pc:#x} slot={slot:#x} target={target}")


def release_size(image, target, size, normal, unwind):
    code = body(target)
    for pc in (normal, unwind):
        path = Path(code, None, image, pc, None)
        path.take("cmp", "rbx, -1")
        skip = path.take("je").operands[0].imm
        path.take("lock dec", "qword ptr [rbx + 8]")
        path.take("jne", hex(skip))
        path.take("mov", f"esi, {size:#x}")
        path.take("mov", "rdi, rbx")
        path.take("xor", "edx, edx")
        if pc == normal:
            path.take("add", "rsp, 8")
            path.take("pop", "rbx")
            path.take("pop", "r14")
        op = path.take("jmp" if pc == normal else "call")
        check(path.pc == skip and rip(op) == 0x64df4a0 and
              image.slots[0x64df4a0] == "0x635de30", "last weak release")
        if pc == unwind:
            path.take("mov", "rdi, r14")
            path.take("call", "0x63f0a50")
    print(f"target {target:#x} normal={normal:#x} unwind={unwind:#x} size={size:#x}")


def reject(label, operation, reason):
    try:
        operation()
    except ValueError as error:
        check(reason in str(error), (label, str(error)))
        print("rejected", label)
        return
    raise ValueError("mutation passed: " + label)


def controls(owner, calls, code, image, frame, cases, join, resume, panic, slot):
    # Change one decoded LSDA record, leaving the ELF identity check intact.
    call = calls[0]
    good = landing(frame, code[call])
    wrong = (*good[:2], PADS[calls[1]][0] - owner, good[3])
    bad = dict(frame, sites=[wrong if row == good else row for row in frame["sites"]])
    reject("swapped clock pad",
           lambda: enter(Path(code, bad, image, call - 5, panic), call, cases[0], False),
           "clock LSDA")
    # A real alternate spill origin outside the old verifier's chosen three LEAs.
    va = 0x2ace693 if owner == POLLS[0][0] else 0x2ad26b1
    original = code[va]
    raw = bytearray(original.bytes)
    raw[original.disp_offset] ^= 1
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    changed = {**code, va: next(decoder.disasm(raw, va))}
    reject("alternate pointer off by one",
           lambda: prove(owner, changed, prior.elf, prior.sec, call, cases[0][-3:], False),
           "wrong pointer origin")
    other = POLLS[1] if owner == POLLS[0][0] else POLLS[0]
    reject("other poll release target",
           lambda: common(Path(code, frame, image, join, panic), slot,
                          other[-1], resume), "release binding")


def replay():
    image = Image(prior.elf)
    # Check the guard slices too, without duplicating the original offline log.
    with contextlib.redirect_stdout(io.StringIO()):
        for case in prior.CASES:
            prior.verify(*case)
    resume_symbol(image)
    handler = body(0x1680cab)
    lea = handler[0x1680caf]
    check(lea.mnemonic == "lea" and lea.op_str == "rdi, [rip - 0x12122f9]" and
          handler[0x1680cb6].mnemonic == "push" and handler[0x1680cb6].op_str == "0x24"
          and handler[0x1680cb8].mnemonic == "pop" and handler[0x1680cb8].op_str == "rsi",
          "cleanup message arguments")
    message = lea.address + lea.size + lea.operands[1].mem.disp
    pos = image._offset(".rodata", message)
    check(prior.elf[pos:pos + 36] == b"panic in a destructor during cleanup", "message")
    expected = {}
    for owner, calls, join, resume, panic, task, slot, target in POLLS:
        code = body(owner)
        frame = image.frame(owner)
        print(f"poll {owner:#x} LSDA={frame['lsda_va']:#x} entries={len(frame['sites'])}")
        cases = [c for c in prior.CASES if c[0] == owner]
        for shared, (call, case) in enumerate(zip(calls, cases, strict=True)):
            evidence = prove(owner, code, prior.elf, prior.sec, call, case[-3:], shared)
            path = Path(code, frame, image, call - 5, panic)
            enter(path, call, case, shared)
            check(path.pc == join, "join")
            print(f"clock {call:#x} pad={PADS[call][0]:#x} guard={case[1]:#x} {evidence}")
        release = common(Path(code, frame, image, join, panic), slot, target, resume)
        print(f"join {join:#x} panic={panic:#x} resume={resume:#x}")
        expected[release] = (slot, hex(target))
        controls(owner, calls, code, image, frame, cases, join, resume, panic, slot)
        task_ops = body(task)
        for offset in (0x159, 0x2cc, 0x385):
            pc = task + offset
            check(pc - 29 in task_ops and pc in task_ops and pc + 6 in task_ops, "task site")
            expected[pc] = (slot, hex(target))
    census(image, expected)
    release_size(image, 0x5a8c9f0, 0xb80, 0x5a8ca00, 0x5a8ca2f)
    release_size(image, 0x5a8ec60, 0x6f0, 0x5a8ed42, 0x5a8ede3)


if __name__ == "__main__":
    replay()
