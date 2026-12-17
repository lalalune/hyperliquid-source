"""Run from repo root. Decode static #115 bytes and test independent Rust."""
import hashlib
import math
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

if not __debug__:
    raise SystemExit('requires assertions')
target = Path('artifacts/node/115/hl-node')
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
elf = ELFFile(target.open('rb'))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
_, records = eh_frame_records(data)
ins = {}
for a, b in [(0x5a10b10, 0x5a10da5), (0x5182640, 0x5182b58), (0x63efe40, 0x63efeb1)]:
    assert [f['end'] for f in records if f['start'] == a] == [b]
    off, = elf.address_offsets(a, b-a)
    code = data[off:off+b-a]
    body = {i.address: i for i in md.disasm(code, a)}
    assert sum(i.size for i in body.values()) == b-a
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in body
    ins.update(body)
    print('FDE', hex(a), hex(b), len(body), hashlib.sha256(code).hexdigest())

def rip(pc):
    i = ins[pc]
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return pc + i.size + i.disp

def number(pc):
    return struct.unpack_from('<d', data, next(elf.address_offsets(rip(pc))))[0]

assert ins[0x5a10c62].operands[0].imm == 0x5182640
rel = elf.get_section_by_name('.rela.dyn')
slots = {r['r_offset']: r for r in rel.iter_relocations()
         if r['r_offset'] in (rip(0x51828ba), rip(0x5a10ce6))}
r = slots[0x64e1890]
assert r['r_info_type'] == 8 and r['r_addend'] == 0x63efe40
r = slots[0x64df508]
assert elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name == 'memcpy'
print('round slot 0x64e1890 -> 0x63efe40, memcpy slot 0x64df508')
scale, sign, bias = map(number, [0x51828b2, 0x63efe44, 0x63efe50])
assert scale == 1000 and sign.hex() == '-0x0.0p+0' and bias == math.nextafter(.5, 0.)
print('scale, sign mask, bias', scale, sign, bias.hex())

def check(flow):
    # Follow both outcomes of all duration tests. Resolve only the two
    # price tests with RBP=0, from the order's +24 word.
    pending = [0x51828c0]
    seen = set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = flow[pc]
        if pc == 0x5182a91:
            assert (i.mnemonic, i.op_str) == ('movsd', 'qword ptr [rbx + 8], xmm0')
            continue
        assert not i.group(cs.CS_GRP_CALL)
        assert not {'xmm0', 'rbp', 'ebp', 'rbx', 'ebx'} & {
            i.reg_name(reg) for reg in i.regs_access()[1]}
        if pc in (0x5182908, 0x518299c):
            assert flow[pc-3].op_str == 'rbp, rbp' and flow[pc-3].mnemonic == 'test'
            assert i.mnemonic == ('je' if pc == 0x5182908 else 'jne')
            pending.append(i.operands[0].imm if i.mnemonic == 'je' else pc+i.size)
        else:
            if i.group(cs.CS_GRP_JUMP):
                pending.append(i.operands[0].imm)
            if i.mnemonic != 'jmp':
                pending.append(pc+i.size)
    assert {0x5182908, 0x518299c, 0x51829a2, 0x5182a91} <= seen
    return len(seen)

print('zero-price CFG instructions through store', check(ins))
for pc, offset, bit in [(0x5182a91, 3, 8), (0x5182908, 1, 1)]:
    buf = bytearray(ins[pc].bytes)
    buf[offset] ^= bit
    mutant, = md.disasm(bytes(buf), pc)
    try:
        check({**ins, pc: mutant})
    except AssertionError:
        print('rejected', hex(pc), buf.hex(), mutant.mnemonic, mutant.op_str)
    else:
        raise ValueError('corruption accepted')

for pc, i in ins.items():
    if (0x63efe40 <= pc < 0x63efeb1 or 0x5182a51 <= pc <= 0x5182a91 or
        0x5a10c67 <= pc <= 0x5a10cb0 or pc in {
            0x5a10c55, 0x5a10c62, 0x5a10cce, 0x5a10cd9, 0x5a10ce1, 0x5a10ce6,
            0x518269a, 0x518269e, 0x51827fb, 0x51828ac, 0x51828b2, 0x51828ba,
            0x5182905, 0x5182908, 0x518297d, 0x5182982, 0x5182999, 0x518299c,
            0x51829a2}):
        print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())

def disp(pc, base, operand=0):
    m = ins[pc].operands[operand].mem
    assert m.base == base
    return m.disp

rsp, rbx = cs.x86.X86_REG_RSP, cs.x86.X86_REG_RBX
origin = disp(0x5a10cd9, rsp, 1)
detail = disp(0x5a10c55, rsp, 1) - origin
assert detail == 8 and ins[0x5a10ce1].operands[1].imm == 712
crate = 'src/node115-twap-advance'
log = subprocess.check_output(['cargo', '+1.95.0', 'test', '--offline', '--locked',
                               '-j2', '--release', '--test', 'wide_event', '--',
                               '--nocapture'], cwd=crate, text=True)
rows = [bytes.fromhex(l[4:]) for l in log.splitlines() if l.startswith('row ')]
assert len(rows) == 7
for row, seconds, price in zip(rows, [-.00049, -.0005, 59.99949, 59.9995, 1e18, math.inf, 59.9995],
                               [0]*6+[500], strict=True):
    x = seconds * scale
    shifted = x + math.copysign(bias, x)
    rounded = math.modf(shifted)[1]
    mins = min(max(int(rounded), 0), 2**64-1)//60000 if math.isfinite(rounded) else 0
    payload = price/1000 if price else rounded
    image = bytearray([165])*712
    user = bytes(range(20))
    for pc, fmt, v in [
        (0x5182a8e, 'Q', bool(price)), (0x5182a91, 'd', payload),
        (0x5182a8a, 'B', 2), (0x5182a5e, 'd', 1.25), (0x5182a63, 'd', 0),
        (0x5182a68, 'd', 0), (0x5182a6d, 'Q', mins), (0x5182a86, 'Q', 86400999),
        (0x5182a46, '16s', user[:16]), (0x5182a4e, '4s', user[16:]),
        (0x5182a56, 'B', 1), (0x5182a76, 'B', 1), (0x5182a7e, 'B', 0)]:
        struct.pack_into('<'+fmt, image, detail+disp(pc, rbx), v)
    for pc, fmt, v in [(0x5a10cb0, 'Q', 4), (0x5a10c8a, 'Q', 1<<63),
                       (0x5a10c92, 'Q', 123), (0x5a10c9e, 'Q', (1970<<13)+32),
                       (0x5a10ca9, 'I', 999999999), (0x5a10c78, '16s', user[:16]),
                       (0x5a10c6c, '4s', user[16:])]:
        struct.pack_into('<'+fmt, image, disp(pc, rsp)-origin, v)
    assert row == image, seconds
    print(seconds, price, row[16:24].hex(), mins, hashlib.sha256(row).hexdigest())
