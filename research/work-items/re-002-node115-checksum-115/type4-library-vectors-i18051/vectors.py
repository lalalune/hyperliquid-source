"""Offline comparison for the reviewed #18052 blob, Python 3.12, libxxhash 0.8.2."""
import ctypes as ct
import hashlib
import importlib.util
from pathlib import Path
import sys

sys.path.insert(0, '.')
from tools import checksum115 as base

def require_hash(path, expected):
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError(f'unexpected {path.name} digest')
    print(path.name, actual)

require_hash(base.TARGET, 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
require_hash(Path(base.__file__), '21b60267b2b3bcd67393a5c5072e4b85c3ba825428c5fd844ac77ff8c117e23d')
path = Path('work/i18051/candidate.py')
require_hash(path, '63bfb89f1139473e915b1c542d73d72b7f571709c4f051f336e7f3945f2e5c98')
spec = importlib.util.spec_from_file_location('reviewed_18052', path)
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)
lib = ct.CDLL('libxxhash.so.0')
assert lib.XXH_versionNumber() == 802
xxh = lib.XXH3_64bits
xxh.argtypes = [ct.c_char_p, ct.c_size_t]
xxh.restype = ct.c_uint64
print('libxxhash', lib.XXH_versionNumber())
table = base.build_table()

def outputs(module, data):
    return (module.compute_checksum(4, data),
            module.compute_checksum_reference(4, data, table))

assert outputs(base, b'') == outputs(pr, b'') == (0, 0)
print('standalone n=0 both pairs return 0')
print('L n trailer XXH3_64bits stored_LE32 base candidate')
def compare(payload, trailer, report):
    length = len(payload)
    data = payload + bytes([trailer])
    helper = xxh(data, length)
    expected = (helper ^ (trailer * 0x6b9083d9)) & 0xffffffff
    stored = expected.to_bytes(4, 'little')
    assert outputs(pr, data) == (expected, expected)
    if length <= 16:
        assert outputs(base, data) == (expected, expected)
    else:
        for func, args in [(base.compute_checksum, (4, data)),
                           (base.compute_checksum_reference, (4, data, table))]:
            try:
                func(*args)
            except ValueError as exc:
                assert 'not modelled' in str(exc) and str(length) in str(exc), exc
            else:
                raise AssertionError(length)
    if report:
        print(length, len(data), f'{trailer:02x}', f'{helper:016x}', stored.hex(),
              'OK' if length <= 16 else 'ValueError', f'{expected:08x}')
    return expected

for data, anchor in [(bytes(129), 0x37f7943eb2f51359), (b'a'*240, 0x993c46d96a01b5c6),
                     (bytes(241), 0x5c5b5d5d40c59ce3), (b'a'*241, 0xf6cfef5c5aca1930)]:
    assert xxh(data, len(data)) == anchor
    for byte in (0, 1, 0x80, 0xff):
        compare(data, byte, True)

sizes = [*range(1, 301), 511, 512, 1024, 1025, 1026, 2049, 2050, 4096, 65536]
for n in sizes:
    data = bytes((7*i+n) & 255 for i in range(n))
    result = compare(data[:-1], data[-1], n in (1, 17, 18, 33, 34, 65, 66, 97, 98,
                                               100, 129, 130, 241, 242) or n >= 511)
    if n == 100:
        assert result == 0x534b1adb
        assert result != ((xxh(data, n) ^ (data[-1]*0x6b9083d9)) & 0xffffffff)
        stored = result.to_bytes(4, 'little')
        assert int.from_bytes(stored[::-1], 'little') != result
        print('n=100 rejected wrong helper length and reversed stored word')
print('cases', 1+16+len(sizes), 'base matched', 18, 'base raised', 16+len(sizes)-17,
      'candidate matched', 1+16+len(sizes), 'per API')
image = base.TARGET.read_bytes()
assert base.check_packet(image, base.PACKET)
print('base packet OK')
try:
    pr.check_packet(image, base.PACKET)
except ValueError as exc:
    assert str(exc) == 'result.json dispatch table mismatch'
    print('PR packet rejected', exc)
else:
    raise AssertionError('expected metadata mismatch')
contents, _ = pr._packet_contents(image)
changed = [name for name, content in contents.items()
           if (base.PACKET/name).read_bytes() != content.encode()]
print('changed by regeneration', sorted(changed))
assert sorted(changed) == ['records.json', 'result.json']
assert base.DISPATCH[:-1] == pr.DISPATCH[:-1]
assert base.DISPATCH[-1][:2] == pr.DISPATCH[-1][:2]
pr.DISPATCH = base.DISPATCH
assert pr.check_packet(image, base.PACKET)
print('PR with base DISPATCH descriptor in memory only: packet OK')
