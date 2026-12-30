from pathlib import Path
from struct import unpack_from
from hashlib import sha256
import sys

assert __debug__
w = Path(sys.argv[1])
b = Path(sys.argv[2]).read_bytes()
src = (w/'a/context').read_bytes()
addr, length, *_ = (w/'symbol').read_text(encoding="utf-8").split()
start = int(addr, 16)
va = 0x5cf3050
pc = 0xfe6ca8 + 8
delta, size = unpack_from('<iI', b, pc)
assert pc+delta == va and size == int(length, 16) == 55


def read(data, address, count):
    base, = unpack_from('<Q', data, 32)
    stride, num = unpack_from('<HH', data, 54)
    for j in range(num):
        kind, _, pos, v, _, length = unpack_from('<IIQQQQ', data, base+j*stride)
        if kind == 1 and v <= address and address+count <= v+length:
            off = pos+address-v
            return data[off:off+count]
    raise AssertionError('unmapped')


def relative(code, base, pos):
    return base+pos+4+unpack_from('<i', code, pos)[0]


slots = {}
for row in (w/'slots').read_text(encoding="utf-8").splitlines():
    a, _, kind, value = row.split()
    assert kind == 'R_X86_64_RELATIVE'
    slots[int(a, 16)] = int(value, 16)
for site, prefix, dst in [(0x2b3c9f1,'ff15',0x5cf2b50), (0x5cf2b81,'488b05',va),
                          (0x5cf2b9c,'ff15',0x1680e80), (0x5cf2bb5,'ff15',0x5ca0d20),
                          (0x5cf2c21,'ff15',0x1680ba0)]:
    op = bytes.fromhex(prefix)
    code = read(b, site, len(op)+4)
    assert code.startswith(op) and slots[relative(code, site, len(op))] == dst

rel = {}
for line in (w/'rel').read_text(encoding="utf-8").splitlines():
    fields = line.split()
    if len(fields) > 2 and fields[2] == 'R_X86_64_PC32':
        off = int(fields[0],16)-start
        if 0 <= off < size:
            print(line)
            assert fields[4:6] == ['.rodata', '+']
            rel[off] = int(fields[3],16)+int(fields[6],16)+4
assert sorted(rel) == [19,44]
compiled = read(src, start, size)
target = read(b, va, size)
for code in [compiled, target]:
    print(sha256(code).hexdigest(), code.hex())
trace = (w/'a/trace').read_bytes().splitlines()


def compare(code, data):
    mask = set()
    for off, dest, n, row in [(19,0x94d786,59,1), (44,0x94d81b,83,0)]:
        assert relative(compiled, start, off) == rel[off]
        assert relative(code, va, off) == dest
        assert unpack_from('<I', code, off+5)[0] == n
        assert read(src, rel[off], n) == read(data, dest, n) == trace[row]
        mask.update(range(off, off+4))
    diff = [i for i in range(size) if compiled[i] != code[i]]
    assert set(diff) <= mask
    return diff


diff = compare(target, b)
print('raw equal', size-len(diff), '/', size, 'diff', diff, 'outside PC32 0')
for at, n in [(0x94d786,59),(0x94d81b,83)]:
    print(hex(at), read(b,at,n).hex())
for pos in (0,19,44,0x94d786,0x94d81b):
    code = bytearray(target)
    if pos < size:
        code[pos] ^= 1
        data = b
    else:
        data = bytearray(b)
        data[pos] ^= 1
    try:
        compare(code,data)
    except AssertionError:
        print('rejected',hex(pos))
    else:
        raise AssertionError('missed mutation')

# Extract the branch constants from the caller and accessor.
def immediate(site, op, width=1):
    prefix = bytes.fromhex(op)
    raw = read(b, site, len(prefix)+width)
    assert raw.startswith(prefix)
    return int.from_bytes(raw[len(prefix):], 'little')


destroyed = immediate(0x5cf2b6e,'83f9')
limit = immediate(0x5cf2bc5,'48b9',8)
missing = immediate(0x5cf2be1,'4883f9')
assert immediate(0x5cf2b6c,'b0') == 1
assert read(b,0x5cf2c27,6).hex() == '6449890631c0'
owner = immediate(0x2b3ca35,'498b8414',4)
dispatch = immediate(0x2b3cb3d,'4981c4',4)
shift = immediate(0x2b3ca32,'c1e2')
stride = immediate(0x2b3cb37,'c1e0')
expected = []
for state in range(3):
    for count in [0,limit-1,limit,2**64-1]:
        for tag in range(3):
            if state == destroyed:
                result = 'Error(1)'
            elif count >= limit:
                result = 'BorrowFailure'
            elif tag == missing:
                result = 'Error(0)'
            else:
                a = owner+(tag << shift)
                d = dispatch+((~tag & 1) << stride)
                result = f'Ready {{ owner_offset: {a}, dispatch_offset: {d} }}'
            expected.append(f'{state} {count} {tag} {result}'.encode())
assert trace[2:] == expected
print('36/36 lookup rows')
