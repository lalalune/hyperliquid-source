"""Static row layout extraction and Rust fixture comparison. Run from repo root."""
import capstone as cs
import hashlib
from pathlib import Path
import struct
import subprocess

assert __debug__
b = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-004 #115 fees', digest, 'capstone', cs.__version__)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V']:
    print(subprocess.check_output(cmd.split(), text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(fde, lo, hi):
    delta, size = struct.unpack_from('<iI', b, fde+8)
    assert (fde+8+delta, size) == (lo, hi-lo)
    raw = b[lo-4096:hi-4096]
    print('FDE', hex(fde), hex(lo), hex(hi), hashlib.sha256(raw).hexdigest())
    code = {i.address: i for i in md.disasm(raw, lo)}
    assert sum(i.size for i in code.values()) == size
    for va, i in code.items():
        print(f'{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    return code


frame = 0xca6ed8
for off, lo, hi, call, probe in [
    (0x252d9c, 0x4716880, 0x471694d, 0x47168ec, 0x3ee6c20),
    (0x252e8c, 0x4716be0, 0x4716cb6, 0x4716c52, 0x3ee6740),
    (0x252ec8, 0x4716cc0, 0x4716d8d, 0x4716d2c, 0x3ee69c0),
]:
    caller = decode(frame+off, lo, hi)
    assert caller[call].operands[0].imm == 0x4717440
    assert caller[call+36].operands[0].imm == probe
    assert [caller[call-x].operands[1].mem.disp for x in (23, 19)] == [56, 64]

h = decode(frame+0x2530e8, 0x4717440, 0x47175ab)
w = decode(frame+0x22f820, 0x45927a0, 0x4592977)
assert h[0x47174b4].operands[0].imm == 0x45927a0
assert w[0x45927ac].operands[0].imm == 0x45927dd
assert w[0x4592901].operands[0].imm == 0x45928c0
mask = (1 << 64)-1


def arithmetic(code, start, end, regs):
    # Static expression reduction of register-only straight-line blocks.
    for pc, ins in code.items():
        if start <= pc < end:
            dst, src = ins.op_str.split(', ')
            y = regs[src] if src.startswith('r') else int(src, 0)
            x = regs.get(dst, 0)
            regs[dst] = {'xor': lambda: x ^ y, 'add': lambda: x+y,
                         'rol': lambda: (x << y) | (x >> (64-y)),
                         'movabs': lambda: y, 'mov': lambda: y}[ins.mnemonic]() & mask


def expected(data):
    k, l = struct.unpack('<QQ', data[:16])
    key = data[16:]
    size = h[0x47174ac].operands[1].imm
    assert size == len(key) == 20
    r = {'rdi': k, 'rsi': l}
    arithmetic(h, 0x4717447, 0x471747b, r)
    stack = {h[pc].operands[0].mem.disp: r[h[pc].op_str.split(', ')[1]]
             for pc in (0x471747b, 0x471747f, 0x4717484, 0x4717489)}
    r = {w[pc].op_str.split(',')[0]: stack[w[pc].operands[1].mem.disp]
         for pc in (0x45928a8, 0x45928ab, 0x45928af, 0x45928b3)}
    stride = w[0x45928fa].operands[1].imm
    end = size & w[0x459289f].operands[1].imm
    for i in range(0, end, stride):
        r['rbx'] = int.from_bytes(key[i:i+stride], 'little')
        arithmetic(w, 0x45928c4, 0x45928fa, r)
    assert size-end == w[0x4592918].operands[1].size
    tail = int.from_bytes(key[end:], 'little') | (size << h[0x47174be].operands[1].imm)
    out = dict(rax=r['rax'], rsi=r['rcx'], rdx=r['r10'], rcx=r['r11'], rdi=tail)
    arithmetic(h, 0x47174d1, 0x47174d4, out)
    arithmetic(h, 0x47174d8, 0x47174db, out)
    arithmetic(h, 0x47174e0, 0x47175a6, out)
    return out['rax']


cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test table_hash -- --nocapture'
lines = subprocess.check_output(cmd.split(), text=True).splitlines()
got = [line for line in lines if line.startswith('volume_hash ')]
assert len(got) == 290
for i, line in enumerate(got):
    data = (1 << i if i < 288 else (0 if i == 288 else (1 << 288)-1)).to_bytes(36, 'little')
    assert line == f'volume_hash {i} {expected(data):016x}'
    print(line)
original = expected(data)
h[0x4717510] = next(md.disasm(bytes.fromhex('4881f6fe000000'), 0x4717510))
assert expected(data) != original
print('matched=290 total=290 finalization_mutation=rejected')
