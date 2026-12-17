"""Static #115 action and delayed writer differential, synthetic records only."""
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'wei-record-dispatch'))
import check as elf

delayed = SimpleNamespace(**runpy.run_path(str(here.parent / 'verify.py')))
signing = delayed.signing
oracle = signing.Oracle(signing.model.load_image(expected=delayed.TARGET))
elf.packet = here


def trace(indices, helpers):
    for va in (0x2bcbbf0, 0x2bce570, delayed.INLINE, delayed.BORROWED, *helpers):
        end = elf.extents[va]
        print('FDE', hex(va), hex(end), elf.digest(elf.binary[va-4096:end-4096]))
        if va in helpers:
            for i in elf.code(va, end):
                print(hex(i.address), i.bytes.hex(), i.mnemonic, *i.op_str.split())
    for i in elf.code(0x2bcbbf0, 0x2bcbc1a):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, *i.op_str.split())
    for idx in indices:
        at = 0x6095dc + idx*4
        raw = elf.binary[at:at+4]
        start = 0x6095dc + int.from_bytes(raw, 'little', signed=True)
        print('index', idx, hex(at), raw.hex(), hex(start))
        assert 0x2bcbbf0 <= start < elf.extents[0x2bcbbf0]
        for i in elf.cs.disasm(elf.binary[start-4096:start-4096+160], start):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, *i.op_str.split())
            if i.mnemonic == 'lea' and 'rip' in i.op_str:
                pos = i.address+i.size+i.operands[1].mem.disp
                print(hex(pos), elf.binary[pos:pos+32].hex())
            if i.mnemonic in ('jmp', 'call'):
                break


def compare(cases):
    lines, want = [], []

    def add(data, result=None, outer=False, pool=b''):
        lines.append(f"{keys} {human if outer else '-'} {data.hex()} {pool.hex()}\n")
        want.append('rejected' if result is None else result.hex())

    count = 0
    for action, pool, flags, corrupt in cases:
        keys, human, front, present, actor = [(flags >> i) & 1 for i in range(5)]
        tag = int.from_bytes(action[:8], 'little')
        body = action[8:].ljust(232, b'\xa5')
        objects = [(signing.STR, pool)] if pool else []
        inner = bytes.fromhex(oracle.wire(tag-134, body, objects, keys, human))
        r = bytearray(328)
        struct.pack_into('<3Q', r, 0, present, 2**64-1, tag)
        r[24:256] = body
        struct.pack_into('<2Q', r, 256, 128, 65536)
        r[272:292] = bytes(range(20))
        r[292:294] = bytes([front, actor])
        r[294:326] = bytes(range(224, 256))
        a, b = [delayed.envelope(oracle, va, r, objects, keys, human)
                for va in (delayed.INLINE, delayed.BORROWED)]
        assert a == b and a.count(inner) == 1
        print(hex(tag), flags, len(action), inner.hex(), hashlib.sha256(a).hexdigest())
        add(action, b'pre'+inner, pool=pool)
        add(r[:314 if actor else 326], a, True, pool)
        add(action[:-1], pool=pool)
        for bad in [action[:7]+b'\xff'+action[8:], *corrupt]:
            add(bad, pool=pool)
            r[16:16+len(bad)] = bad
            add(r, outer=True, pool=pool)
        count += 1
    with tempfile.TemporaryDirectory() as tmp:
        probe = elf.compile_probe(tmp)
        actual = subprocess.check_output([probe], input=''.join(lines), text=True).splitlines()
    assert len(actual) == len(want)
    print('writer pairs', count, 'matches', sum(x == y and x != 'rejected' for x,y in zip(actual,want)),
          'rejects', actual.count('rejected'), 'SHA256 newline results',
          hashlib.sha256('\n'.join(actual).encode()).hexdigest())
    for i, (x,y) in enumerate(zip(actual,want)):
        assert x == y, (i,x,y)


def cases():
    for flags in range(32):
        for tag in (0x86, 0x8b, 0xc6, 0xce):
            yield struct.pack('<Q', tag), b'', flags, []
        for value in [None, delayed.NUMBERS[(flags // 2) % 10]]:
            head = struct.pack('<QQ', 0x98, int(value is not None))
            data = head if value is None else head + struct.pack('<Q', value)
            yield data, b'', flags, [struct.pack('<QQQ', 0x98, bad, 1) for bad in (2, 1 << 56)]


if __name__ == '__main__':
    trace([0, 5, 64, 72, 18], [0x2610920, 0x29181f0, 0x290b200])
    for i in elf.code(0x2bce063, 0x2bce074):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, *i.op_str.split())
    compare(cases())
