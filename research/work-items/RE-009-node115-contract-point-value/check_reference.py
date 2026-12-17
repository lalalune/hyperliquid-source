"""Check the C API point-read transcript and independently unpack its wire values."""
from pathlib import Path
try:
    import msgpack
except ModuleNotFoundError:
    from pip._vendor import msgpack

p = Path(__file__).with_name('expected.txt')
rows = [line.split() for line in p.read_text().splitlines()]
assert len(rows) == 5 and msgpack.version == (1, 1, 2)
values = [b'', bytes.fromhex('6000'), bytes.fromhex('ef0100') + bytes(range(20)), bytes.fromhex('ef01'), None]
for i, ((key, value), expected) in enumerate(zip(rows,values),1):
    assert bytes.fromhex(key) == b'Ec' + bytes([i])*32
    if expected is None:
        assert value == 'missing'
    else:
        assert msgpack.unpackb(bytes.fromhex(value),raw=False) == expected
print('four persisted binary values and the exact-key miss reproduced')
