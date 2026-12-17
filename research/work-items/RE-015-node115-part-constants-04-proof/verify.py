"""Static, bounded x86 data-flow evaluator for the critical location lookup."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = Path('artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
print("RE-015 #3909 Linux AMD64 node #115", SHA)
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(data))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(start, end, fde, cie):
    # These two CIEs use pcrel sdata4 for initial_location.
    eh = elf.get_section_by_name('.eh_frame')
    assert eh['sh_addr'] == eh['sh_offset'] and eh['sh_addr'] <= cie < fde
    back, rel, size = struct.unpack_from('<IiI', data, fde + 4)
    assert fde + 4 - back == cie and fde + 8 + rel == start and size == end - start
    text = elf.get_section_by_name('.text')
    off = start - text['sh_addr'] + text['sh_offset']
    raw = data[off:off + size]
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE {fde:x} [{start:x},{end:x}) {size}B", hashlib.sha256(raw).hexdigest())
    return ins


caller = body(0x1509b70, 0x150acf5, 0x104b8d8, 0x103d604)
code = body(0x1554dc0, 0x15550e7, 0xcb6c9c, 0xca6ed8)
for ins, start, end in [(caller, 0x150a1b8, 0x150a20d), (caller, 0x150aa59, 0x150aa6b),
                        (code, 0x1554dce, 0x1554de4), (code, 0x1554eeb, 0x1554f1f),
                        (code, 0x1554f9c, 0x1554fb5)]:
    for pc, i in ins.items():
        if start <= pc < end:
            print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
assert caller[0x150a208].operands[0].imm == min(code)
assert caller[0x150a1f3].op_str == 'rsi, [r12 + 0x160]'
assert caller[0x150a200].op_str == 'rdx, qword ptr [rsp + 0x1e0]'
assert caller[0x150a1df].operands[0].imm == caller[0x150a1ed].operands[0].imm == 0x150a399
assert caller[0x150a1dc].operands[1].imm == caller[0x150aa5d].operands[1].imm == 18
assert caller[0x150a1e5].operands[1].imm == 0x4e221
assert 0x150a1cd + caller[0x150a1c6].operands[1].mem.disp == 0x64e0918
assert 0x1554f3e + code[0x1554f37].operands[1].mem.disp == 0x64df9f8
relocs = elf.get_section_by_name('.rela.dyn')
slots = {r['r_offset']: r for r in relocs.iter_relocations()
         if r['r_offset'] in (0x64e0918, 0x64df9f8)}
assert slots[0x64e0918]['r_addend'] == 0x64f06c0
assert elf.get_section(relocs['sh_link']).get_symbol(slots[0x64df9f8]['r_info_sym']).name == 'bcmp'
print('64e0918 -> 64f06c0; 64df9f8 -> bcmp')

MASK = (1 << 64) - 1
visited = set()


def evaluate(ins, key, field):
    # Abstract addresses for the two input spans. Only scalar loads are supported.
    regs = {'rdx': 0x10000, 'rsi': 0, 'rdi': 0}
    desc = struct.pack('<QQI', 0, len(key), field)

    def reg(x):
        name = i.reg_name(x)
        return {'eax': 'rax', 'edx': 'rdx', 'edi': 'rdi', 'r8b': 'r8',
                'r9d': 'r9'}.get(name, name)

    def value(op):
        mask = (1 << (8 * op.size)) - 1
        if op.type == X86_OP_REG:
            return regs[reg(op.reg)] & mask
        if op.type == X86_OP_IMM:
            return op.imm & mask
        assert op.type == X86_OP_MEM
        m = op.mem
        addr = regs[reg(m.base)] + m.disp
        if m.index:
            addr += regs[reg(m.index)] * m.scale
        if i.mnemonic == 'lea':
            return addr & mask
        buf = key
        if addr >= 0x10000:
            addr -= 0x10000
            buf = desc
        assert 0 <= addr <= len(buf) - op.size
        return int.from_bytes(buf[addr:addr + op.size], 'little')

    pc = 0x1554dce
    for _ in range(4096):
        if pc == 0x1554f18:
            return regs['rbp'], regs['rax']
        visited.add(pc)
        i = ins[pc]
        pc += i.size
        op = i.mnemonic
        dst, *args = i.operands
        if op.startswith('j'):
            if op == 'jmp' or {'je': zero, 'jne': not zero, 'jae': not carry,
                               'jbe': carry or zero}[op]:
                pc = value(dst)
            continue
        if op == 'mul':
            product = regs['rax'] * value(dst)
            regs['rax'], regs['rdx'] = product & MASK, product >> 64
            continue
        name = reg(dst.reg)
        if op == "xor" and args[0].type == X86_OP_REG and dst.reg == args[0].reg:
            regs[name] = 0
            zero = True
            continue
        b = value(args[-1]) if args else 1
        if op in ('mov', 'movabs', 'movzx', 'lea'):
            regs[name] = b
            continue
        if op == 'imul':
            regs[name] = (value(dst) * b) & MASK
            continue
        a = value(dst)
        if op == 'cmp':
            zero, carry = a == b, a < b
            continue
        if op == 'test':
            zero = (a & b) == 0
            continue
        if op == 'rol':
            result = (a << b) | (a >> (64 - b))
        elif op == 'shr':
            result = a >> b
        elif op == 'shl':
            result = a << b
        else:
            result = {'xor': a ^ b, 'add': a + b, 'inc': a + 1,
                      'and': a & b, 'or': a | b}[op]
        regs[name] = result & ((1 << (8 * dst.size)) - 1)
        zero = regs[name] == 0
    raise AssertionError('outside bounded hash CFG')


source = Path('src/global-constants/tests/critical_location/location.rs')
driver = source.read_text() + """
fn main() {
    for n in 0..=257usize {
        let key: Vec<_> = (0..n).map(|i| (i * 197 + 123) as u8).collect();
        for field in [0, 1, 0x80000000, u32::MAX] {
            println!("{}", location_hash(&key, field));
        }
    }
}
"""
with tempfile.TemporaryDirectory(dir='work') as tmp:
    exe = Path(tmp) / 'probe'
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-O', '-', '-o', exe],
                   input=driver, text=True, check=True)
    actual = list(map(int, subprocess.check_output([exe], text=True).splitlines()))
assert len(actual) == 258 * 4
for idx, got in enumerate(actual):
    n, k = divmod(idx, 4)
    key = bytes((j * 197 + 123) & 255 for j in range(n))
    field = [0, 1, 1 << 31, 0xffffffff][k]
    expected = evaluate(code, key, field)
    assert (got, got >> 57) == expected, (n, field, got, expected)
    if k == 3 and n in (0, 3, 4, 7, 8, 16, 17, 32, 33, 48, 49, 257):
        print(f'n={n} field=ffffffff hash={got:016x} tag={got >> 57:02x}')
assert visited == {pc for pc in code if 0x1554dce <= pc < 0x1554f18 or 0x1555081 <= pc < 0x15550c5}
print(len(actual), 'hash/tag pairs agree;', len(visited), 'distinct hash instructions')

# Corrupt a copy of the rotate immediate, preserving a valid CFG and input digest.
pc = 0x1554f0d
bad = bytearray(code[pc].bytes)
assert bad[-1] == 20
bad[-1] ^= 1
mutant = dict(code)
mutant[pc] = next(md.disasm(bad, pc))
wrong = evaluate(mutant, b'', 0)[0]
assert wrong != actual[0]
print(f'negative control rol 20 -> 21 rejected: {wrong:016x} != {actual[0]:016x}')
