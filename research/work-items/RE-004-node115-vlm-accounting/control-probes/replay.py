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


def trace(c, i, distance):
    width = c[37].operands[2].imm
    tag = i*127//19
    start = (13*i+63)%64
    hash_word = (tag << 57) | start
    control = bytearray([128]*64)
    control[start] = tag
    slots = [0]*64
    if distance < 64:
        slot = (start+distance)%64
        control[slot] = tag
        slots[slot] = 1
    control[(start+32)%64] = 255
    rows = bytearray(width*2)
    key = bytes([66])*20
    for end in (width, width*2):
        rows[end-24:end-4] = key
    rows[width-24+i] ^= 1
    # Walk the decoded group and candidate branches with SIMD masks.
    pos, stride = hash_word, 0
    for _ in range(4):
        pos &= 63
        group = (control*2)[pos:pos+c[17].operands[1].size]
        bits = sum(1 << lane for lane, v in enumerate(group)
                   if v == hash_word >> c[4].operands[1].imm)
        while bits:
            lane = (bits & -bits).bit_length()-1
            row = slots[(pos+lane)&63]
            bits &= bits-1
            masks = []
            for load, off in [(39, 0), (42, c[41].disp)]:
                base = row*width+c[load].disp
                n = c[load].operands[1].size
                masks.append(sum((a == z) << k for k, (a, z) in enumerate(zip(
                    rows[base:base+n].ljust(16,b'\0'), key[off:off+n].ljust(16,b'\0')))))
            if masks[0] & masks[1] == c[46].operands[1].imm:
                return row
        if 255 in group:
            return 99
        stride += c[55].operands[1].imm
        pos += stride
    raise AssertionError('no terminal group')


def validate(c):
    for j, dest in [(24,49),(47,22),(48,60),(52,60),(57,16),(34,71)]:
        assert c[j].operands[0].imm == c[dest].address
    for j, op in [(4,'shr'),(19,'pcmpeqb'),(25,'tzcnt'),(34,'jae'),(44,'pand'),
                  (47,'jne'),(49,'pcmpeqb'),(52,'jne'),(55,'add'),(56,'add'),
                  (57,'jae'),(64,'cmovne')]:
        assert c[j].mnemonic == op
    assert c[32].disp == -8 and c[29].operands[1].mem.scale == 8
    assert c[37].operands[2].imm-24 == c[39].disp == c[42].disp-16


out = subprocess.check_output('cargo test -q --locked --offline --manifest-path src/node115-fees/Cargo.toml --test probe probe_layouts -- --nocapture'.split(), text=True)
actual = [line for line in out.splitlines() if line.startswith('probe ')]
expected = []
for fde, call, end in [(0xe6eefc,0x4716c76,0x3ee687c),(0xe6ef5c,0x4716d50,0x3ee6aec),
                       (0xe6efbc,0x4716910,0x3ee6d4c)]:
    x = next(md.disasm(b[call-4096:call-4091],call))
    assert x.mnemonic == 'call'
    print(hex(call), x.bytes.hex(), x.mnemonic, x.op_str)
    c = [v for v in decode(fde,x.operands[0].imm,end).values() if v.mnemonic != 'nop' or v.address-x.operands[0].imm < 80]
    assert len(c) == 76
    validate(c)
    n = c[37].operands[2].imm
    for i in range(20):
        for distance in [0,1,15,16,35,48,63,64]:
            expected.append(f'probe {n} {i} {distance} {trace(c,i,distance)}')
    raw = bytearray(c[47].bytes)
    raw[-1] ^= 1
    c[47] = next(md.disasm(raw,c[47].address))
    try:
        validate(c)
    except AssertionError:
        print('rejected altered candidate backedge')
    else:
        raise AssertionError
print(*actual, sep='\n')
assert actual == expected and len(actual) == 480
print('480/480 probe traces')
