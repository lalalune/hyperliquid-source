"""Both delayed writers under static interpretation vs the Rust snapshot API."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'wei-record-dispatch'))
import check as elf

elf.packet = here
with tempfile.TemporaryDirectory() as tmp:
    probe = elf.compile_probe(tmp)
    sys.path.insert(0, str(here.parent))
    import runpy
    from types import SimpleNamespace
    delayed = SimpleNamespace(**runpy.run_path(str(here.parent / "verify.py")))
    signing = delayed.signing
    image = signing.model.load_image(expected=delayed.TARGET)
    oracle = signing.Oracle(image)
    for va in (delayed.BORROWED, delayed.INLINE, 0x282f570, 0x22ec540):
        end = elf.extents[va]
        print('FDE', hex(va), hex(end), elf.digest(elf.binary[va-4096:end-4096]))
        for i in elf.code(va, end):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, *i.op_str.split())
    specs = signing.layouts()
    arms = signing.rows(here.parents[1] / 'RE-010-action-serialize-tag-dispatch-115/arms.tsv')
    arms = [r for r in arms if int(r['fde_start'], 16) == signing.DISPATCH]
    routes = list(signing.routes(image))
    nums = delayed.NUMBERS
    lines, expected = [], []
    tags = [0x87, 0xa3, 0xa8, 0xae, 0xb6, 0xb9, 0xbb, 0xbc, 0xc3, 0xc4, 0xcb, 0xcf, 0xd2, 0xd3, 0xd4]
    for j, tag in enumerate(tags):
        idx = tag - 134
        for flags in range(32):
            keys, human, front, present, actor = [(flags >> i) & 1 for i in range(5)]
            buf, objects = delayed.named.setup(idx, arms[idx]['rust_variant'],
                                              routes[idx][3] == 'User', specs, flags % 4)
            pool = bytearray()
            for ptr, data in objects:
                pos = ptr - signing.STR
                assert len(pool) <= pos <= 1024
                pool.extend(bytes(pos-len(pool)) + data)
            r = bytearray(0x148)
            n = flags+j
            struct.pack_into('<3Q', r, 0, present, nums[n%10], tag)
            r[4:8] = bytes.fromhex("fdb97531")
            r[24:256] = buf[:232]
            struct.pack_into('<2Q', r, 256, nums[(n+4)%10], nums[(n+7)%10])
            r[272:292] = bytes(range(20))
            r[292:294] = bytes([front, actor])
            r[294:326] = bytes(range(224, 256))
            a, b = [delayed.envelope(oracle, va, r, objects, keys, human)
                    for va in (delayed.INLINE, delayed.BORROWED)]
            assert a == b
            record = r[:314 if actor else 326]
            if flags in (0, 11, 29):
                print(hex(tag), flags, 'x86', a.hex())
            invalid = [record[:-1]]
            for at in (0, 3, 23, 292, 293):
                bad = record.copy()
                bad[at] = 2
                invalid.append(bad)
            canonical = r.copy()
            canonical[4:8] = bytes(4)
            for data in (record, r, canonical, *invalid):
                lines.append(f'{keys} {human} {data.hex()} {signing.STR} {pool.hex()}\n')
                expected.append(a.hex() if data in (record, r, canonical) else 'rejected')
    actual = subprocess.check_output([probe], input=''.join(lines), text=True).splitlines()
assert len(actual) == len(expected)
for i, (a, b) in enumerate(zip(actual, expected)):
    assert a == b, (i, a, b)
print('paired writers', len(tags)*32, 'matches', len(actual)-actual.count('rejected'),
      'rejects', actual.count('rejected'), 'SHA256 newline results',
      hashlib.sha256('\n'.join(actual).encode()).hexdigest())
