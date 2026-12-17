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
assert fold[0x561dbe9].operands[2].imm == 0x510
assert fold[0x561dbf0].operands[1].imm == 0x60
assert fold[0x561dd27].operands[1].imm == 0x3f0
layouts = []
for site, fde, lo, hi, call, pfde, probe, end, scaled, raw in [
    (0x561dc1c, 0xef9d64, 0x4716be0, 0x4716cb6, 0x4716c52,
     0xe6eefc, 0x3ee6740, 0x3ee687c, 0x561dc3c, 0x561dc40),
    (0x561dd33, 0xef9da0, 0x4716cc0, 0x4716d8d, 0x4716d2c,
     0xe6ef5c, 0x3ee69c0, 0x3ee6aec, 0x561dd50, 0x561dd54),
]:
    assert fold[site].operands[0].imm == lo
    lookup = decode(fde, lo, hi)
    assert lookup[lo+11].operands[1].mem.disp == 16
    assert lookup[call].operands[0].imm == 0x4717440
    assert lookup[call+23].operands[1].imm == 24
    assert lookup[call+36].operands[0].imm == probe
    code = decode(pfde, probe, end)
    assert code[probe+14].operands[1].mem.disp == 8
    scale = code[probe+105].operands[1].mem.scale
    disp = code[probe+119].operands[1].mem.disp
    width = code[probe+139].operands[2].imm
    lanes = [fold[x].operands[1].mem.disp for x in (scaled, raw)]
    layouts.append((scale, disp, width, lanes))

packet = Path(__file__).resolve().parent
prior = packet.parent/'table-hash'
traces = subprocess.check_output(['python3', prior/'replay.py'])
assert traces == (prior/'offline.log').read_bytes()
hashes = [int(s.split()[2], 16) for s in traces.splitlines() if s.startswith(b'volume_hash ')]
limit = 2**64-1


def resolve(layout, mode, value, bit, fallback):
    scale, disp, width, lanes = layout
    size = [0, 1, 1, 2, 2][mode]
    rows = bytearray(width*3)
    for i in range(3):
        struct.pack_into('<QQ', rows, i*width+(80 if width == 152 else 64), value+i, limit)
        rows[(i+1)*width-5] = int((mode, i) not in [(2, 0), (4, 1)])
    candidates = range(size)
    if size == 2:
        h = hashes[bit]
        data = bytearray([255]*304)
        for lane, index in [(0, 0), (15, 1)]:
            slot = (h+lane)&31
            struct.pack_into('<Q', data, 248-slot*8, index)
            data[256+slot] = h >> 57
        data[288:] = data[256:272]
        start = h & 31
        candidates = [struct.unpack_from('<Q', data, 256+disp-scale*((start+j)&31))[0]
                      for j in range(16) if data[256+start+j] == h >> 57]
    for i in candidates:
        assert i < size
        offset = i*width
        if not any(rows[offset+width-24:offset+width-4]):
            return [struct.unpack_from('<Q', rows, offset+x)[0] for x in lanes]
    return [fallback, 0]


cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test table_fold table_matrix -- --nocapture'
out = subprocess.check_output(cmd.split(), text=True, stderr=subprocess.STDOUT)
got = [line for line in out.splitlines() if line.startswith('maps ')]
assert len(got) == 250
for i in range(125):
    entries = [resolve(layouts[0], i%5, 10, 0, 3),
               resolve(layouts[0], i//5%5, 100, 63, 3),
               resolve(layouts[1], i//25, 1000, 66, 7)]
    for j, seed in enumerate([5, limit-1112]):
        total = [0, 0]
        reports = 0
        for pair in entries+[[seed, 0]]:
            for lane, amount in enumerate(pair):
                wide = total[lane]+amount
                reports += wide > limit
                total[lane] = min(limit, wide)
        line = got[2*i+j]
        assert line == f'maps {i} {seed} {total[0]} {reports}', line
        print(line)
bad = (8, 0, *layouts[0][2:])
try:
    resolve(bad, 4, 10, 0, 3)
except AssertionError:
    print('bucket_displacement_mutation=rejected')
else:
    raise AssertionError('accepted wrong bucket displacement')
print('matched=250 total=250')
