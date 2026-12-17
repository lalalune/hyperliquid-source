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


fold = decode(0xf886e8, 0x561dba0, 0x561de37)


def layout(fde, call, end, stride, loads, probe):
    assert fold[call].mnemonic == 'call'
    start = fold[call].operands[0].imm
    code = decode(fde, start, end)
    width = code[stride].operands[-1].imm
    assert code[stride].mnemonic == 'imul'
    assert code[stride-2].mnemonic == 'jae' and code[stride-5].op_str == 'rax, rbx'
    assert code[stride-9].op_str == 'rax, qword ptr [rax - 8]'
    direct = [i.operands[0].imm for i in code.values()
              if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM]
    assert direct == [0x4717440, probe]
    keys = [(i.disp, i.operands[1].size) for i in code.values()
            if i.mnemonic in ('movdqu', 'movd') and '[r12' in i.op_str]
    assert keys == [(width-24, 16), (width-8, 4)]
    assert sum(i.mnemonic == 'pcmpeqb' for i in code.values()) == 2
    assert any(i.op_str == 'ecx, 0xffff' for i in code.values())
    lanes = [fold[x].disp for x in loads]
    assert lanes[1] == lanes[0]+8
    print('width,key,lanes', width, keys, lanes)
    return width, keys, lanes


perp = layout(0xef9d64, 0x561dc1c, 0x4716cb6, 0x4716c89, [0x561dc3c, 0x561dc40], 0x3ee6740)
spot = layout(0xef9da0, 0x561dd33, 0x4716d8d, 0x4716d63, [0x561dd50, 0x561dd54], 0x3ee69c0)
assert [perp[0], spot[0]] == [152, 112]


def row(layout, ident, flip=20, raw=None):
    width, keys, lanes = layout
    data = bytearray(range(ident, ident+width))
    data[-24:-4] = bytes([90])*20
    key = bytearray([90])*20
    if flip < 20:
        key[flip] ^= 1
    if key != b''.join(data[x:x+n] for x, n in keys):
        return None
    if raw is not None:
        struct.pack_into('<Q', data, 88 if width == 152 else 72, raw)
    return tuple(struct.unpack_from('<Q', data, off)[0] for off in lanes)


cmd = 'cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml -q --test indexed -- --nocapture --test-threads=1'
print(cmd)
run = subprocess.run(cmd.split(), text=True, capture_output=True, check=True)
print(run.stdout.strip())
assert run.stderr.count('index out of bounds') == 2
print('bounds failures confirmed', 2)
limit = 2**64-1


def check(prefix, rows):
    scaled = raw = carries = 0
    for s, r in rows:
        carries += int(scaled+s > limit) + int(raw+r > limit)
        scaled, raw = min(limit, scaled+s), min(limit, raw+r)
    expected = f'{prefix} {min(limit, 7+scaled)} {carries+int(7+scaled > limit)}'
    assert expected in run.stdout, expected


for i in range(21):
    check(f'single {i}', [row(perp, 1, i) or (3, 0), row(spot, 2, i) or (5, 0)])
check('probe None', [(3, limit), (3, limit), (5, 1)])
for i in range(2):
    check(f'probe Some({i})', [(3, limit), row(perp, 1+2*i), row(spot, 2+2*i)])
    check(f'raw {i}', [row(perp, 1, raw=limit-1), row(spot, 2, raw=1+i)])
print('26/26 row traces matched')
