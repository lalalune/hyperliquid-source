from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(56, b'SystemBoleAction', 0x28cd0b0)
elf.arm(74, b'borrowLend', 0x291d2b0)
d['trace']([56, 74], [0x28cd0b0, 0x291d2b0, 0x269b7b0])
for index, dest in enumerate([0x269b7ca, 0x269b887, 0x269b809, 0x269b847]):
    va = 0x5f2b60 + index*4
    raw = elf.binary[va:va+4]
    assert 0x5f2b60 + int.from_bytes(raw, 'little', signed=True) == dest
    print('operation', index, hex(va), raw.hex(), hex(dest))
for va, target in [(0x2755900, 0x2bce570), (0x2755c50, 0x2bcbbf0)]:
    ins = elf.code(va, elf.extents[va])
    j, = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(target)]
    for i in ins[j-6:j+1]:
        elf.show(i)


def cases():
    base = d['signing'].STR
    for flags in range(32):
        token = d['delayed'].NUMBERS[(flags//2) % 10]
        op = (flags//2) % 4
        for present in range(2):
            wei = d['delayed'].NUMBERS[(flags//2+3) % 10]
            raw = struct.pack('<QIIQQ', 0xbe, present, 0xaabbccdd, wei, token)
            bad = [raw + bytes([x]) for x in (4, 255)]
            bad.append(raw[:8] + struct.pack('<I', 257) + raw[12:] + bytes([op]))
            yield raw + bytes([op]), b'', flags, bad
            n = [0, 31, 32, 255, 256, 8, 4, 35][(flags//2) % 8]
            pool = b'pad' + b'1'*n
            cap, ptr, size = (n+4, base+3, n) if present else (1 << 63, 2**64-1, 2**64-1)
            raw = struct.pack('<QQQQQ', 0xd0, cap, ptr, size, token)
            bad = [raw + bytes([x]) for x in (4, 255)]
            for addr, length in [(base-1, 1), (base+3, n+1), (2**64-1, 2), (base, 2**32)]:
                bad.append(struct.pack('<QQQQQB', 0xd0, 1, addr, length, token, op))
            yield raw + bytes([op]), pool, flags, bad


d['compare'](cases())
