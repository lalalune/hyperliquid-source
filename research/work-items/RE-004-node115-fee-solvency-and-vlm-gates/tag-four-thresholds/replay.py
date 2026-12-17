"""Static #115 tag-four gate and binary64 differential from the project root."""
import capstone as cs
from hashlib import sha256
from pathlib import Path
import struct
import subprocess

assert __debug__
b = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-004 #115 fees', digest, 'capstone', cs.__version__)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V']:
    print(subprocess.check_output(cmd.split(), text=True).strip())
fde = 0xf87298
delta, n = struct.unpack_from('<iI', b, fde+8)
start = fde+8+delta
assert (start, start+n) == (0x560eb10, 0x560f890)
print('FDE', hex(fde), hex(start), n, sha256(b[start-4096:start-4096+n]).hexdigest())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for lo, hi in [(0x560f166, 0x560f513), (0x560f832, 0x560f85e)]:
    for i in md.disasm(b[lo-4096:hi-4096], lo):
        ins[i.address] = i
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    assert i.address+i.size == hi
assert ins[0x560f1f8].operands[0].imm == 0x5ab7f60
assert ins[0x560f16a].op_str == 'r13b, 4'
assert ins[0x560f49f].mnemonic == 'jo'
assert ins[0x560f49f].operands[0].imm == 0x560f832
assert ins[0x560f4be].mnemonic == 'jae' and ins[0x560f4cb].mnemonic == 'jge'
assert all(ins[v].operands[0].imm == 0x560f513 for v in (0x560f4be, 0x560f4cb))
code = ins[0x560f4fa].operands[1].imm


def constant(pc, op):
    i = ins[pc]
    assert i.mnemonic == op
    va = pc+i.size+i.disp
    data = b[va:va+16]
    print(op, hex(va), data.hex())
    return data


high = constant(0x560f4d3, 'unpcklps')
bias = struct.unpack('<dd', constant(0x560f4da, 'subpd'))
scale = struct.unpack('<dd', constant(0x560f500, 'divpd'))


def display(value):
    # UNPCKLPS interleaves two low dwords with high exponent words.
    v = struct.pack('<Q', value)
    return sum(struct.unpack('<d', v[k:k+4]+high[k:k+4])[0]-bias[k//4] for k in (0, 4))


def bits(x):
    return struct.pack('>d', x).hex()


cmd = 'cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml -q --test tag_four -- --nocapture'
print(cmd)
lines = {line for line in subprocess.check_output(cmd.split(), text=True).splitlines() if line.startswith('case ')}
assert len(lines) == 120
limit = (1 << 63)-1
rejects = 0
for line in sorted(lines):
    print(line)
    _, v, f, a, d, s, payload = line.split(' ', 6)
    volume, floor, base, delta, signed = map(int, (v, f, a, d, s))
    assert base >= 0
    total = base+delta
    report = int(total > limit)
    # CMP unsigned uses CF. For signed CMP, JGE tests SF == OF.
    diff = min(total, limit)-signed
    sf = bool(diff & (1 << 63))
    of = not (-limit-1 <= diff <= limit)
    expected = 'pass'
    if volume < floor and sf != of:
        expected = f'{code:x} {bits(display(floor)/scale[0])} {bits(float(signed)/scale[1])}'
        rejects += 1
    assert payload == f'{expected} {report}'
assert display(2**64-1) == float(2**64)
assert display(2**63+1) != float(-2**63+1)
assert scale != scale[::-1]
print('120/120 matched', rejects, 'rejections', 120-rejects, 'continuations')
for pc, correct in [(0x560f4be, 'jae'), (0x560f4cb, 'jge')]:
    changed = bytearray(ins[pc].bytes)
    changed[0] ^= 1
    assert next(md.disasm(changed, pc)).mnemonic != correct
    print('inverted branch rejected', hex(pc))
assert bits(display(13)/scale[1]) != bits(display(13)/scale[0])
print('swapped divisors change payload')
