"""MIT. Compare both inner registration wrappers and check the missing-user edge."""
from pathlib import Path
from runpy import run_path
from hashlib import sha256
from struct import unpack_from

here = Path(__file__).parent
common = here.parents[1] / 'RE-010-node115-set-referrer-source/inner-wrappers/replay.py'
assert sha256(common.read_bytes()).hexdigest() == '63530f467ca2b3db6037570b95e0a67e78d4bc4368c85a497005b925d8d6d029'
checks = run_path(str(common))
checks['replay'](here, 15, (0x285c730, 0x5342cd0), 173,
                 0x64e6a38, 0x3c193d0, 'register')

elf = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(elf).hexdigest() == checks['PIN']


def raw(va, count):
    return elf[va-4096:va-4096+count]


def relative(va, size):
    return va + size + unpack_from('<i', raw(va, size), size-4)[0]


for va in (0x285c730, 0x5342cd0):
    body = raw(va, 173)
    assert body[15:21].hex() == '4983f865720c'
    assert body[21:27].hex() == '66c743105801'
    assert body[44:51].hex() == 'c7042400000000'
    assert body[62:65].hex() == '4531c9'
    assert body[71:80].hex() == '66817c2410a201750f'

# Six saved registers, local frame, and the return address above the stack mode.
prefix = raw(0x3c193d0, 44)
assert prefix[:13].hex() == '554157415641554154534881ec'
assert prefix[31:34].hex() == '4889fd'
assert prefix[34:37].hex() == '80bc24' and prefix[41:] == bytes.fromhex('007464')
assert 6*8 + unpack_from('<I', prefix, 13)[0] + 8 == unpack_from('<I', prefix, 37)[0]
assert 0x3c193fc + prefix[43] == 0x3c19460
lookup = raw(0x3c19460, 28)
assert lookup[:15].hex() == '48893424488dbeb00000004c89fee8'
assert relative(0x3c1946e, 5) == 0x4716f00
assert lookup[19:24].hex() == '4885c00f84'
assert relative(0x3c19476, 6) == 0x3c19623
miss = raw(0x3c19623, 11)
assert miss.hex() == '66c74500a900e9f40a0000'
print('mode', hex(0x3c193d0), prefix.hex(), 'lookup', hex(0x3c19460), lookup.hex(),
      'miss', hex(0x3c19623), miss.hex())
