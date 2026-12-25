"""Offline RE-002 #3929. Run from repository root."""
from collections import deque
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, CS_OP_IMM, CS_OP_REG
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")

binary = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(binary).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
vendor = Path("src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb")
for file, expected, fragments in [
    ("db/c.cc", "7908f0307c6e4d7b8ddee6e897d9ddadeeef623e5f8ec06e54d90d0162754496",
     ["return new rocksdb_options_t;", "opt->rep.create_if_missing = v;",
      "opt->rep.PrepareForBulkLoad();", "DB::Open(options->rep, std::string(name), &db)"]),
    ("options/options.cc", "f9538bdbc5e3576eb6b70a6f38bafeab3d95440593d70a2308d98ac642be3122",
     ["Options::PrepareForBulkLoad()", "max_write_buffer_number = 6;",
      "max_compaction_bytes = (static_cast<uint64_t>(1) << 60);"])
]:
    source = (vendor / file).read_bytes()
    assert sha256(source).hexdigest() == expected
    assert all(fragment.encode() in source for fragment in fragments)
    print("comparison", file, expected)

elf = ELFFile(BytesIO(binary))
assert elf['e_machine'] == 'EM_X86_64' and elf.little_endian
code = elf.get_section_by_name('.text')
ro = elf.get_section_by_name('.rodata')
frames = elf.get_section_by_name('.eh_frame')
md = Cs(CS_ARCH_X86, CS_MODE_64)


def read(section, va, size):
    delta = va - section['sh_addr']
    assert 0 <= delta <= section['sh_size'] - size
    pos = section['sh_offset'] + delta
    return binary[pos:pos + size]


def body(fde, start, end):
    # FDE pointer encoding pcrel sdata4 for these CIEs.
    size, back, rel, length = unpack_from('<IIiI', read(frames, fde, 16))
    cie = fde + 4 - back
    assert size >= 12 and cie in (0xca6ed8, 0x103d604, 0x13d7108)
    assert fde + 8 + rel == start and start + length == end
    data = read(code, start, length)
    instructions = {a: (n, op, args) for a, n, op, args in md.disasm_lite(data, start)}
    assert sum(row[0] for row in instructions.values()) == length
    print(f"fde {fde:#x} [{start:#x},{end:#x}) sha256={sha256(data).hexdigest()}")
    return instructions


slots = {0x64e6c58: 0x5d35660, 0x64e7378: 0x5d34c50,
         0x64e7380: 0x5d34c70, 0x64e6f90: 0x5d33cb0}
records = [(a, i, v) for a, i, v in iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
           if a in slots]
assert sorted(records) == sorted((a, 8, v) for a, v in slots.items())
for a, v in slots.items():
    print(f"RELATIVE {a:#x} -> {v:#x}")


def indirect(a, slot, data=None):
    data = read(code, a, 6) if data is None else data
    assert data[:2] == b'\xff\x15'
    actual = a + 6 + unpack_from('<i', data, 2)[0]
    if actual != slot:
        raise ValueError(f"{a:#x} slot {actual:#x} expected {slot:#x}")


detail = Cs(CS_ARCH_X86, CS_MODE_64)
detail.detail = True
aliases = {
    'rbx': {'rbx', 'ebx', 'bx', 'bl', 'bh'},
    'rbp': {'rbp', 'ebp', 'bp', 'bpl'},
    'rsi': {'rsi', 'esi', 'si', 'sil'},
    **{reg: {reg + suffix for suffix in ('', 'd', 'w', 'b')} for reg in ('r12', 'r13')}
}


def route(ins, start, end, preserved):
    """One intraprocedural CFG witness with an unchanged callee-saved base."""
    protected = set().union(*(aliases[r] for r in preserved))
    todo = deque([(start, [])])
    seen = set()
    while todo:
        a, path = todo.popleft()
        if a in seen or a not in ins:
            continue
        seen.add(a)
        if a == end:
            return path + [a]
        n, op, args = ins[a]
        if op in ('ret', 'ud2', 'int3'):
            continue
        if op.startswith('j') and args.startswith('0x'):
            todo.append((int(args, 16), path + [a]))
        if op == 'jmp':
            continue
        inst = next(detail.disasm(read(code, a, n), a))
        if op == 'call' and 'rsi' in protected:
            continue
        if protected.intersection(inst.reg_name(r) for r in inst.regs_access()[1]):
            continue
        todo.append((a + n, path + [a]))
    raise AssertionError(hex(end))


def reload(args, reg, offset):
    if args != f"rdi, qword ptr [{reg} + {offset:#x}]":
        raise ValueError(f"reload {args} expected +{offset:#x}")


for fde, lo, hi, create, bulk, base, offset, saved, site, helper in [
    (0x117c1fc, 0x2ad7140, 0x2adce3a, 0x2ad9155, 0x2ad9197, 'rbx', 0x608, 'r12', 0x2ad9269, 0x2a0e110),
    (0x1196788, 0x2cad9b0, 0x2cb1dff, 0x2caddf0, 0x2cade37, 'r12', 0x3a0, 'rbx', 0x2cadefc, 0x2a0e110),
    (0x13a9d84, 0x5a64aa0, 0x5a69c05, 0x5a65373, 0x5a653b6, 'r13', 0x5a8, 'r12', 0x5a65489, 0x5828160)
]:
    ins = body(fde, lo, hi)
    seq = [a for a in ins if create <= a <= bulk]
    assert [ins[a][1] for a in seq] == [
        'call', 'test', 'je', 'mov', 'mov', 'xorpd', 'movupd', 'mov', 'mov', 'call', 'mov', 'call']
    indirect(create, 0x64e6c58)
    assert ins[seq[1]][2] == 'rax, rax'
    assert ins[seq[3]][2] == f'qword ptr [{base} + {offset+32:#x}], rax'
    assert ins[seq[4]][2] == f'qword ptr [{base} + {offset:#x}], 0'
    assert ins[seq[6]][2] == f'xmmword ptr [{base} + {offset+16:#x}], xmm0'
    assert ins[seq[7]][2] == 'rdi, rax' and ins[seq[8]][2] == 'esi, 1'
    indirect(seq[9], 0x64e7378)
    reload(ins[seq[10]][2], base, offset + 32)
    indirect(bulk, 0x64e7380)
    path = route(ins, bulk, site, {base})
    lea = next(a for a in path if ins[a][1:] == ('lea', f'{saved}, [{base} + {offset:#x}]'))
    tail = route(ins, lea + ins[lea][0], site, {saved})
    assert ins[tail[-3]][1:] == ('mov', 'rsi, ' + saved)
    assert ins[tail[-2]][1:] == ('mov', 'rdx, r14')
    assert ins[site][1:] == ('call', hex(helper))
    print(f"create={create:#x} store={seq[3]:#x} [{base}+{offset+32:#x}] "
          f"flag(1)={seq[9]:#x} reload={seq[10]:#x} bulk={bulk:#x} "
          f"lea={lea:#x} RSI={base}+{offset:#x} {site:#x}->{helper:#x}")

for fde, lo, hi, stash, reg, load, site, raw in [
    (0x1169938, 0x2a0e110, 0x2a0e680, 0x2a0e124, 'r12', 0x2a0e313, 0x2a0e327, 0x2a0e800),
    (0x137f268, 0x5828160, 0x58287c0, 0x5828171, 'rbp', 0x5828477, 0x5828483, 0x5828940)
]:
    ins = body(fde, lo, hi)
    assert ins[stash][1:] == ('mov', reg + ', rsi')
    path = route(ins, stash + 3, load, {reg})
    assert ins[load][1:] == ('mov', f'rsi, qword ptr [{reg} + 0x20]')
    route(ins, load + ins[load][0], site, {'rsi'})
    assert ins[site][1:] == ('call', hex(raw))
    print(f"save={stash:#x} {reg}=RSI load={load:#x} RSI=[{reg}+0x20] "
          f"{site:#x}->{raw:#x} taken=" + ','.join(hex(a) for a,b in zip(path,path[1:]) if a+ins[a][0]!=b))

assert 0x2a0e31f + unpack_from('<i', read(code, 0x2a0e31b, 4))[0] == 0x6026d8
assert read(code, 0x2a0e318, 3) == bytes.fromhex('488d0d')
assert read(ro, 0x6026d8, 1) == b'\0'
assert 0x6012ec + unpack_from('<i', read(ro, 0x6012ec, 4))[0] == 0x2a0e82e
print("RCX=0x6026d8 selector=0 table=0x6012ec -> 0x2a0e82e")
for fde, lo, hi, call in [(0xd79150, 0x2a0e800, 0x2a0e9f0, 0x2a0e845),
                          (0xf9cdc0, 0x5828940, 0x5828a2e, 0x582896e)]:
    ins = body(fde, lo, hi)
    if lo == 0x2a0e800:
        assert ins[0x2a0e81b][2] == 'eax, byte ptr [rcx]'
        assert 0x2a0e825 + unpack_from('<i', read(code, 0x2a0e821, 4))[0] == 0x6012ec
        assert [ins[a][1:] for a in (0x2a0e825,0x2a0e829,0x2a0e82c)] == [
            ('movsxd','rax, dword ptr [rdi + rax*4]'), ('add','rax, rdi'), ('jmp','rax')]
    if lo == 0x2a0e800:
        assert ins[0x2a0e82e][2] == 'qword ptr [rsp + 8], 0'
        assert ins[0x2a0e837][2] == 'rax, [rsp + 8]'
    else:
        assert ins[0x582895a][2] == 'qword ptr [rsp], 0'
        assert ins[0x5828962][2] == 'rax, rsp'
    assert [ins[call-i][1:] for i in (9,6,3)] == [
        ('mov','rdi, rsi'), ('mov','rsi, rdx'), ('mov','rdx, rax')]
    indirect(call, 0x64e6f90)
    print(f"{call:#x} open RDI=inner RSI=path RDX=error-out")

ctor = body(0x13d7708, 0x5d35660, 0x5d356ad)
assert ctor[0x5d35665][2] == 'edi, 0x590'
assert ctor[0x5d3567f][2] == 'rdi, [rbx + 0x290]'
assert ctor[0x5d3568f][2] == 'rax, rbx'
flag = body(0xfed9c4, 0x5d34c50, 0x5d34c5b)
assert flag[0x5d34c54][1:] == ('test', 'sil, sil')
assert flag[0x5d34c57][1:] == ('setne', 'byte ptr [rdi]')
wrapper = body(0xfed9ec, 0x5d34c70, 0x5d34c79)
assert wrapper[0x5d34c74][1:] == ('jmp', '0x60b2170')
bulk_body = body(0x1012b04, 0x60b2170, 0x60b21ea)
print("allocation argument=0x590 second constructor at +0x290 flag=[RDI+0] bulk tail=0x60b2170")
stores = {}
registers = {}
md.detail = True
for a, (size, op, args) in bulk_body.items():
    inst = next(md.disasm(read(code, a, size), a))
    if op in ('endbr64', 'ret'):
        continue
    dst, src = inst.operands
    if op == 'pxor':
        assert dst.reg == src.reg
        registers[dst.reg] = 0
        continue
    assert op in ('mov', 'movabs', 'movups')
    if src.type == CS_OP_MEM:
        assert inst.reg_name(src.mem.base) == 'rip' and not src.mem.index
        addr = a + size + src.mem.disp
        val = int.from_bytes(read(ro, addr, src.size), 'little')
        print(f"pool {addr:#x}={val:#018x}")
    elif src.type == CS_OP_IMM:
        val = src.imm
    elif args == 'rax, rdi':
        continue
    else:
        val = registers[src.reg]
    if dst.type == CS_OP_REG:
        registers[dst.reg] = val
    else:
        assert inst.reg_name(dst.mem.base) == 'rdi' and not dst.mem.index
        stores[dst.mem.disp] = (dst.size, val)
assert stores == {
    0x518: (4, 1 << 30), 0x318: (8, (1 << 62) + 2), 0x320: (4, 1 << 30),
    0x540: (1, 1), 0x358: (8, 1 << 60), 0x290: (8, (1 << 32) + 6),
    0xdc: (4, 4), 0xd4: (4, 2), 0x328: (8, 1 << 28), 0x368: (16, 0)}
print("RDI+offset/bytes=value", ' '.join(f"{k:#x}/{s}={v:#x}" for k,(s,v) in sorted(stores.items())))
native = body(0x13d7238, 0x5d33cb0, 0x5d33da7)
assert native[0x5d33cbc][1:] == ('mov', 'rbp, rdi')
assert native[0x5d33cee][1:] == ('mov', 'rsi, rbp')
assert native[0x5d33cf4][1:] == ('call', '0x5e65530')
print("0x5d33cb0 RDI -> RBP -> RSI at 0x5d33cf4 -> 0x5e65530")

bad = bytearray(read(code, 0x2cade37, 6))
bad[2] -= 8
try:
    indirect(0x2cade37, 0x64e7380, bad)
except ValueError as err:
    print("REJECT", err)
else:
    raise AssertionError("redirect accepted")
bad = bytearray(read(code, 0x5a653af, 7))
bad[3] -= 8
try:
    reload(next(md.disasm(bytes(bad), 0x5a653af)).op_str, 'r13', 0x5c8)
except ValueError as err:
    print("REJECT", err)
else:
    raise AssertionError("wrong inner accepted")
print("PASS 3 caller paths, 2 open adapters, 4 RELATIVE slots, 2 rejected controls")
