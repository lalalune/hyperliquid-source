"""Emit library words for the Rust reader after checking both Python APIs."""
import ctypes as ct
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, '.')
from tools import checksum115 as model

image = model.TARGET.read_bytes()
assert hashlib.sha256(image).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert model.check_packet(image)
print('historical packet passed', file=sys.stderr)
lib = ct.CDLL('libxxhash.so.0')
assert lib.XXH_versionNumber() == 802
xxh = lib.XXH3_64bits
xxh.argtypes = [ct.c_char_p, ct.c_size_t]
xxh.restype = ct.c_uint64
table = model.build_table()

def check(data, word):
    assert model.compute_checksum(4, data) == word
    assert model.compute_checksum_reference(4, data, table) == word

check(b'', 0)
counts = [0] * 4
for n in [*range(257), *(k+d for k in (512, 1024, 1088, 2048, 4096, 65536) for d in (-1, 0, 1))]:
    payload = bytes((7*i+n+1) & 255 for i in range(n))
    helper = xxh(payload, n)
    assert model._type4_payload(payload) == helper
    for tag in (0, 1, 25, 128, 255):
        data = payload + bytes([tag])
        word = (helper ^ (tag * 0x6b9083d9)) & 0xffffffff
        wrong = (xxh(data, n+1) ^ (tag * 0x6b9083d9)) & 0xffffffff
        check(data, word)
        if n == 99 and tag == 25:
            assert word == 0x534b1adb
            print('issue n=100', hex(word), word.to_bytes(4, 'little').hex(), file=sys.stderr)
        counts[(n > 16) + (n > 128) + (n > 240)] += 1
        print(n, tag, f'{word:08x}', f'{wrong:08x}')
print('libxxhash 802 Python per API by payload band', counts, 'plus standalone empty', file=sys.stderr)
