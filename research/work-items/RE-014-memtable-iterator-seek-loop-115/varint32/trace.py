"""Static #115 checks for the default-provider slice consumed by the seek loop."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

image = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(image).hexdigest()
if digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise SystemExit('wrong node')
print('node #115 Linux x86-64', digest)


def check(value, expected):
    if value != expected:
        raise ValueError((value, expected))


# PC-relative sdata4 extents in this image's .eh_frame.
for fde, entry, end in [(0x13ec4a4, 0x5f09050, 0x5f09850),
                        (0xfff500, 0x5f05e10, 0x5f05e7b),
                        (0x101d404, 0x61bd4f0, 0x61bd53b)]:
    delta, width = unpack_from('<iI', image, fde + 8)
    check((fde + 8 + delta, width), (entry, end - entry))
    print(f'FDE {fde:#x} [{entry:#x},{end:#x})')
slots = [a for dst, kind, a in iter_unpack('<QQq', image[0x6be8:0x16a8b0])
         if dst == 0x64ed7b0 and kind == 8]
check(slots, [0x5f05e10])
print('R_X86_64_RELATIVE 0x64ed7b0 -> 0x5f05e10')


def ins(va, expected):
    raw = bytes.fromhex(expected)
    check(image[va - 4096:va - 4096 + len(raw)], raw)
    print(f'{va:#x} {raw.hex()}')
    return raw


# Output pointer, provider comparison, pre-zeroed length and first byte.
ins(0x5f09365, '488d442420 48890424')
gate = ins(0x5f09391, '483b0518445e00')
check(0x5f09398 + unpack_from('<i', gate, 3)[0], 0x64ed7b0)
ins(0x5f093a5, 'ff5018 c744242000000000 0fb628 4c8d6001 4084ed 7917')
limit = ins(0x5f093bc, '488b1424 488d7005 4889c7')[7]
call = ins(0x5f093c7, 'e824412b00')
check(0x5f093cc + unpack_from('<i', call, 1)[0], 0x61bd4f0)
ins(0x5f093cc, '8b6c2420 4989c4 89ed')
trailer = ins(0x5f093dd, '4883ed08 4c89642410 48896c2418')[3]
ins(0x5f0941c, '488b4348 488b3424 488d542410 488d7820 488b4020 ff5010')
ins(0x5f09434, '85c0 7558 498b5500 498b4508 488b4402f8 4939042c 7247')
ins(0x5f09492, '488b03 488b4048')
# Shift, accumulation, continuation cutoff, dword output and null return.
step = ins(0x61bd508, '83e77f d3e7 83c107 4109f8 83f91c 7720')
ins(0x61bd518, '4839f0 731b 0fb638 4883c001 4084ff 78df')
ins(0x61bd529, 'd3e7 4409c7 893a c3')
ins(0x61bd538, '31c0 c3')
shift = step[7] * (limit - 1)
check(shift, step[13])

# Register arithmetic at the slice stores. None denotes a null pointer,
# integers denote offsets past the start of the prefix. No dereferences.
for prefix, expected in [('8980808010', (5, 9)), ('ffffffff7f', (5, 0xffffffff)),
                         ('8080808010', (5, 0)), ('8080808080', (None, 0))]:
    buf = bytes.fromhex(prefix)
    length = 0
    offset = None
    for index, byte in enumerate(buf[:limit]):
        if byte < 128:
            length = sum((x & step[2]) << (step[7] * i)
                         for i, x in enumerate(buf[:index+1])) % (1 << 32)
            offset = index + 1
            break
    check((offset, length), expected)
    print(f'{prefix} next={offset} dword={length} user_len={(length - trailer) % (1 << 64):#x}')
