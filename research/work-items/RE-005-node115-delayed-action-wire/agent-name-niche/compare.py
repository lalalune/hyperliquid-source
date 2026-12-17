"""Exercise the optional name branch with identical address, chain and nonce."""
from pathlib import Path
import runpy

base = Path(__file__).resolve().parent.parent
builder = runpy.run_path(str(base / 'builder-fee-address/compare.py'))
elf = builder['elf']
builder['dump'](0x226a3b0)
call = elf.code(0x2d3e13d, 0x2d3e143)[0]
got = call.address + call.size + call.operands[0].mem.disp
print('address formatter', hex(got), hex(elf.image.word(got)))
assert got == 0x64e4d08 and elf.image.word(got) == 0x2eabb50
assert elf.binary[0x616964:0x61696d] == b'agentName'


def states(st):
    ptr = elf.ref.STR_AT.to_bytes(8, 'little')
    yield 'nil', (1 << 63).to_bytes(8, 'little') + b'\xff' * 16 + st[24:]
    yield 'empty', bytes(8) + ptr + bytes(8) + st[24:]
    if int.from_bytes(st[:8], 'little') != 1 << 63:
        yield 'original', st
    for n in (31, 32, 255, 256):
        word = n.to_bytes(8, 'little')
        yield str(n), word + ptr + word + st[24:]


builder['compare'](1, b'approveAgent', 0x2d3df10, states)
