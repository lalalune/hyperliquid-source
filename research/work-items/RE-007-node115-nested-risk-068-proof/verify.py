# SPDX-License-Identifier: MIT
"""Offline #115 notional collector exception edges. Run from repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(BytesIO(raw))
assert elf["e_machine"] == "EM_X86_64"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
dw = elf.get_dwarf_info()
sec = dw.eh_frame_sec
frames = CallFrameInfo(sec.stream, sec.size, sec.address, dw.structs, for_eh_frame=True)
dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
dis.detail = True


def read(section, va, size):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    start = s["sh_offset"] + off
    return raw[start:start + size]


def decode(addr, code):
    ins = {i.address: i for i in dis.disasm(code, addr)}
    assert sum(i.size for i in ins.values()) == len(code)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
    return ins


def body(entry, start, end):
    f = frames._parse_entry_at(entry - sec.address)
    assert f['initial_location'] == start and f['address_range'] == end - start
    code = read(".text", start, end - start)
    ins = decode(start, code)
    print(f"FDE {entry:x} {start:x}..{end:x} {len(code)}B {len(ins)} instructions")
    return f, ins


base, end = 0x3db8470, 0x3db8983
frame, caller = body(0x126bde4, base, end)
_, share = body(0xec33d4, 0x44dcf80, 0x44dd1a4)
_, grow = body(0xea5250, 0x43bd910, 0x43bd99e)
lsda = frame.lsda_pointer
assert lsda == 0x30ca84
table = read(".gcc_except_table", lsda, 33)
print(f"LSDA {lsda:x}", table.hex())

# Decode the call-site table with omitted LPStart/type table and ULEB128 fields.
def parse(data):
    assert data[:3] == b'\xff\xff\x01'
    stream = BytesIO(data[3:])

    def number():
        value = 0
        for shift in range(0, 64, 7):
            b = stream.read(1)
            assert b
            value |= (b[0] & 127) << shift
            if b[0] < 128:
                return value
        raise ValueError("oversize ULEB")

    size = number()
    limit = stream.tell() + size
    assert limit == len(data) - 3
    rows = []
    while stream.tell() < limit:
        start = base + number()
        stop = start + number()
        pad = number()
        assert number() == 0 and start < stop
        assert start in caller and (stop in caller or stop == end)
        assert not rows or rows[-1][1] <= start
        assert not pad or base + pad in caller
        rows.append((start, stop, base + pad if pad else 0))
    return rows


def operand(i):
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


slots = {0x64df480, 0x64df498, 0x64df4a0, 0x64df620, 0x64df830, 0x64e4ea8}
rel = {slot: add for slot, info, add in iter_unpack(
    '<QQq', elf.get_section_by_name('.rela.dyn').data()) if slot in slots and info == 8}
assert rel == {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
               0x64df620: 0x1680cbf, 0x64df830: 0x1680c10, 0x64e4ea8: 0x4524e40}
plt = next(dis.disasm(read(".plt", 0x63f0a50, 6), 0x63f0a50))
assert plt.mnemonic == 'jmp'
jumps = elf.get_section_by_name('.rela.plt')
symbols = elf.get_section(jumps['sh_link'])
assert [symbols.get_symbol(r['r_info_sym']).name for r in jumps.iter_relocations()
        if r['r_offset'] == operand(plt) and r['r_info_type'] == 7] == ['_Unwind_Resume']
print(f"Resume PLT {plt.address:x} JUMP_SLOT {operand(plt):x} _Unwind_Resume")


def calls(ins):
    return {a: operand(i) for a, i in ins.items() if i.mnemonic == 'call'}


edges = calls(caller)
assert list(edges.values()) == [
    0x37c5ba0, 0x44dcf80, 0x64df480, 0x37c5ba0, 0x43bd910, 0x64e4ea8,
    0x64e4ea8, 0x64df830, 0x64df620, 0x64df498, 0x64df4a0, 0x63f0a50]
assert list(calls(share).values()) == [0x64df830, 0x64e4ea8, 0x64e4ea8, 0x64df620]
print("share peers", " ".join(f"{a:x}->{v:x}" for a, v in calls(share).items()))


def sequence(ins, addr, expected):
    for want in expected.split('|'):
        i = ins[addr]
        actual = i.mnemonic + ' ' + i.op_str
        assert actual == want, (hex(addr), actual, want)
        addr += i.size
    return addr


sequence(caller, 0x3db84a6, 'lea r12, [rsp + 0x40]')
sequence(caller, 0x3db851c,
         'mov rdx, qword ptr [rax]|mov rdi, r12|mov rsi, r14|call 0x44dcf80|'
         'cmp byte ptr [rsp + 0x40], 0|je 0x3db84b0|jmp 0x3db855e')
assert sequence(caller, 0x3db855e,
                'movups xmm0, xmmword ptr [rsp + 0x48]|movups xmm1, xmmword ptr [rsp + 0x58]|'
                'movaps xmmword ptr [rsp + 0xc0], xmm1|movaps xmmword ptr [rsp + 0xb0], xmm0|'
                'mov edi, 0x80') == 0x3db857d
sequence(caller, 0x3db8583,
         'test rax, rax|je 0x3db894a|movaps xmm0, xmmword ptr [rsp + 0xb0]|'
         'movaps xmm1, xmmword ptr [rsp + 0xc0]|movups xmmword ptr [rax + 0x10], xmm1|'
         'movups xmmword ptr [rax], xmm0|mov qword ptr [rsp], 4|'
         'mov qword ptr [rsp + 0x28], rax|mov qword ptr [rsp + 8], rax|'
         'mov qword ptr [rsp + 0x10], 1')
sequence(caller, 0x3db8825,
         'cmp rsi, qword ptr [rsp]|jne 0x3db8852|mov edx, 1|mov ecx, 8|'
         'mov r8d, 0x20|mov rdi, rsp|call 0x43bd910|mov rax, qword ptr [rsp + 8]')
sequence(grow, 0x43bd962,
         'mov r14, rdi|mov rdx, qword ptr [rdi + 8]|mov rdi, rsp|mov rcx, rbx|'
         'call 0x43bd550|cmp dword ptr [rsp], 1|je 0x43bd98e|'
         'mov rax, qword ptr [rsp + 8]|mov qword ptr [r14 + 8], rax|mov qword ptr [r14], rbx')
sequence(caller, 0x3db8907, 'mov rax, qword ptr [rsp + 0x10]|mov qword ptr [rbx + 0x10], rax|'
         'movups xmm0, xmmword ptr [rsp]|movups xmmword ptr [rbx], xmm0')


def reachable(skip=None):
    seen, pending = set(), [base]
    while pending:
        pc = pending.pop()
        if pc == skip or pc in seen:
            continue
        seen.add(pc)
        i = caller[pc]
        if i.group(cs.CS_GRP_JUMP):
            pending.append(operand(i))
        if i.mnemonic not in ('jmp', 'ret', 'ud2') and pc != 0x3db8954:
            pending.append(pc + i.size)
    return seen


protected = {0x3db8683: 0x3db895c, 0x3db883e: 0x3db895a, 0x3db889b: 0x3db895a,
             0x3db88d8: 0x3db895a, 0x3db8933: 0x3db895e, 0x3db8942: 0x3db895e}
normal = reachable()
assert set(protected) <= normal and not set(protected.values()) & normal
for store in (0x3db85a3, 0x3db85b0, 0x3db85b5):
    assert not set(protected) & reachable(store)
assert 0x3db8525 in reachable(0x3db85a3)
print("normal CFG: capacity/pointer/length initialization dominates 6 protected calls")


def check_table(data, verbose=False):
    rows = parse(data)
    for a, b, pad in rows:
        if verbose:
            print(f"[{a:x},{b:x}) landing={pad:x} action=0")
    for a, dest in edges.items():
        last = a + caller[a].size - 1
        hits = [pad for lo, hi, pad in rows if lo <= a <= last < hi]
        assert hits == [protected.get(a, 0)], f"landing mismatch {a:x}"
        if verbose:
            print(f"{a:x} -> {dest:x} resolved={rel.get(dest, dest):x} landing={hits[0]:x}")


check_table(table, True)
cfi = frame.get_decoded().table
for addr in set(protected) | set(protected.values()) | {0x3db8975, 0x3db897e}:
    rule = [r['cfa'] for r in cfi if r['pc'] <= addr][-1]
    assert (rule.reg, rule.offset) == (7, 272)
print("CFA=rsp+272 at protected calls, pads, release and resume")


def cleanup(ins):
    sequence(ins, 0x3db895a, 'jmp 0x3db895e')
    sequence(ins, 0x3db895c, 'jmp 0x3db895e')
    assert sequence(ins, 0x3db895e,
                    'mov rbx, rax|mov rsi, qword ptr [rsp]|test rsi, rsi|je 0x3db897b|'
                    'mov rdi, qword ptr [rsp + 8]|shl rsi, 5|xor edx, edx') == 0x3db8975
    release = ins[0x3db8975]
    assert release.mnemonic == 'call' and operand(release) == 0x64df4a0
    assert release.address + release.size == 0x3db897b
    assert sequence(ins, 0x3db897b, 'mov rdi, rbx|call 0x63f0a50') == end


cleanup(caller)
for a, i in caller.items():
    if a >= 0x3db895a:
        print(f"{a:x} {i.bytes.hex():12} {i.mnemonic} {i.op_str}")


def reject(name, test, marker):
    try:
        test()
    except AssertionError as exc:
        assert marker in str(exc), exc
        print("REJECT", name, str(exc))
    else:
        raise AssertionError("accepted " + name)


# Mutate copies after authentication. Keep the landing target an instruction
# boundary and the ULEB width constant. No binary is written or executed.
bad = bytearray(table)
bad[12:14] = (0x8b, 0x0a)
assert parse(bad)[1][2] == 0x3db897b
reject("iterator skips release", lambda: check_table(bad), "landing mismatch 3db8683")
for addr, value, name, marker in [
    (0x3db8972, 4, "16-byte stride", "shl rsi, 4"),
    (0x3db896e, 16, "length as pointer", "[rsp + 0x10]"),
]:
    copy = bytearray(read(".text", base, end - base))
    copy[addr - base] = value
    changed = decode(base, bytes(copy))
    reject(name, lambda: cleanup(changed), marker)
print("PASS 5 ranges, 12 calls, 6 protected, 3 landing entries, 3 rejected controls")
