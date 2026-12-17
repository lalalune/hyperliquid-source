"""Follow both error branches in complete, independently linked iterator bodies."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, 'tools')
import bole_rate115 as elf

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print("node #115", digest)
target = elf.load_image(expected=digest)
local = elf.Image(Path(sys.argv[1]).read_bytes())
symbols = subprocess.check_output(['nm', '-S', sys.argv[1]], text=True).splitlines()


def symbol(name):
    row, = [r.split() for r in symbols if r.endswith(name)]
    print(row)
    return int(row[0], 16)


def raw(img, va, size):
    off = img.offset(va)
    return img.blob[off:off+size]


def body(img, va, size):
    assert img.exact_fde(va) == (va, va+size)
    data = raw(img, va, size)
    print('FDE', hex(va), size, sha256(data).hexdigest(), data.hex())
    return data


def dest(pc, ins):
    return pc + len(ins) + int.from_bytes(ins[-4:], 'little', signed=True)


def trace(img, start, helper, branches, size):
    code = body(img, start, size)
    edges = []
    for offset, guard in zip(branches, ['83f8010f85', '488b88c00200004885c90f84']):
        test = bytes.fromhex(guard)
        assert code[offset:offset+len(test)] == test
        pc = dest(start+offset, code[offset:offset+len(test)+4])
        assert start <= pc <= start+size-15
        tail = raw(img, pc, 15)
        assert tail[:3].hex() == '488d3d' and tail[7:9].hex() == 'ff15'
        assert tail[13:].hex() == '0f0b'
        loc = dest(pc, tail[:7])
        slot = dest(pc+7, tail[7:13])
        rel = img.relative()
        assert rel[slot] == helper
        record = raw(img, loc, 24)
        name = raw(img, rel[loc], int.from_bytes(record[8:16], 'little'))
        print('guard, tail, Location, path, GOT, helper',
              *map(hex, [start+offset, pc, loc, rel[loc], slot, helper]),
              record.hex(), name)
        edges.append((record, name))
    handler = body(img, helper, 25)
    assert handler[7:10].hex() == '488d3d' and handler[14:21].hex() == 'be2b000000ff15'
    msg = dest(helper+7, handler[7:14])
    panic = dest(helper+19, handler[19:])
    assert img.relative()[panic] == (0x1680e60 if img is target else symbol("9panicking5panic"))
    literal = raw(img, msg, 43)
    print('message', hex(msg), literal, 'next GOT', hex(panic), hex(img.relative()[panic]))
    return edges, handler[:10]+handler[14:21], literal


expected = trace(target, 0x45050e0, 0x1680c10, (0x59, 0x120), 588)
actual = trace(local, symbol(' next_position'), symbol('option13unwrap_failed'), (0x55, 0x130), 604)
assert actual == expected and actual[0][0] != actual[0][1]
print('matched 2/2 Location records with paths and 2/2 helper edges, 17/17 invariant helper bytes')
for slot, delta in [(0x648f338, 1), (0x64df830, 1)]:
    rel = target.relative()
    rel[slot] += delta
    try:
        assert trace(target, 0x45050e0, 0x1680c10, (0x59, 0x120), 588) == actual
    except AssertionError:
        print('detected shifted relocation', hex(slot))
    else:
        raise RuntimeError('missed mutation')
    finally:
        rel[slot] -= delta
