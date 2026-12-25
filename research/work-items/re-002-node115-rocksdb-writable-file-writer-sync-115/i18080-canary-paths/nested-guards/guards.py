"""RE-001 #18080. Read-only x86-64 ELF analysis from repository root."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone as cs

assert __debug__
b = Path('artifacts/node/115/hl-node').read_bytes()
sha = lambda x: hashlib.sha256(x).hexdigest()
assert sha(b) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(sys.version.split()[0], cs.__version__, sha(b))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
plt = 0x63f0d70


def show(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())


def binding(stub):
    j, push, tail = md.disasm(stub, plt)
    assert j.mnemonic == 'jmp' and j.operands[0].mem.base == cs.x86.X86_REG_RIP
    got = plt + j.size + j.operands[0].mem.disp
    assert push.mnemonic == 'push' and tail.op_str == '0x63f0a30'
    pos = 0x16a8b0 + 24 * push.operands[0].imm
    offset, info, add = struct.unpack_from('<QQq', b, pos)
    assert offset == got and info & 0xffffffff == 7 and add == 0
    sym = 0x340 + 24 * (info >> 32)
    name = 0x3af0 + struct.unpack_from('<I', b, sym)[0]
    assert b[name:name+17] == b'__stack_chk_fail\0'
    for i in (j, push, tail):
        show(i)
    print('JUMP_SLOT', hex(pos), b[pos:pos+24].hex(), hex(got),
          'dynsym', hex(sym), b[sym:sym+24].hex(), hex(name), b[name:name+17])


stub = b[plt-4096:plt-4080]
binding(stub)
bad = bytearray(stub)
bad[2] ^= 8
try:
    binding(bytes(bad))
except AssertionError:
    print('adjacent GOT slot rejected')
else:
    raise RuntimeError('bad slot accepted')


def body(fde, start, size):
    n, cie, rel, span = struct.unpack_from('<IIii', b, fde)
    assert fde+8+rel == start and span == size and cie
    raw = b[start-4096:start-4096+size]
    print('FDE', hex(fde), b[fde:fde+4+n].hex(), hex(start), hex(start+size), sha(raw))
    code = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in code.values()) == size
    return code


def reachable(code, start, stop):
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen or pc == stop:
            continue
        seen.add(pc)
        i = code[pc]
        if i.mnemonic == 'ret' or (i.mnemonic == 'call' and i.op_str == hex(plt)):
            continue
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
            if i.mnemonic == 'jmp':
                continue
        todo.append(pc + i.size)
    return seen


def check(fde, start, size, slot, branch):
    code = body(fde, start, size)
    ins = list(code.values())
    load, = [i for i in ins if i.mnemonic == 'mov' and 'fs:[0x28]' in i.op_str]
    save = ins[ins.index(load)+1]
    read, sub, jump = ins[ins.index(code[branch])-2:ins.index(code[branch])+1]
    assert load.op_str == 'rax, qword ptr fs:[0x28]'
    assert save.op_str == f'qword ptr [rsp + {slot:#x}], rax'
    assert read.op_str == f'rax, qword ptr [rsp + {slot:#x}]'
    assert save.mnemonic == read.mnemonic == 'mov'
    assert sub.mnemonic == 'sub' and sub.op_str == load.op_str and jump.mnemonic == 'jne'
    fail = code[jump.operands[0].imm]
    assert fail.mnemonic == 'call' and fail.op_str == hex(plt)
    ret, = [i for i in ins if i.mnemonic == 'ret']
    for i in (load, save, read, sub, jump, fail, ret):
        show(i)
    assert ret.address in reachable(code, start, None)
    for i in (load, save, read, sub, jump):
        assert ret.address not in reachable(code, start, i.address)
    assert reachable(code, fail.address, None) == {fail.address}
    print('one RET reachable, zero with any guard instruction removed from graph')
    return code


outer = check(0x1400794, 0x6052800, 494, 0x28, 0x6052883)
for site, entry, fde, size, slot, branch in [
        (0x60528a6, 0x6051a20, 0x14006a8, 2908, 0x168, 0x6051fab),
        (0x60528ef, 0x604c900, 0x14003b0, 2983, 0x1d8, 0x604d090)]:
    call = outer[site]
    assert call.mnemonic == 'call' and call.op_str == hex(entry)
    show(call)
    show(outer[site+call.size])
    check(fde, entry, size, slot, branch)
