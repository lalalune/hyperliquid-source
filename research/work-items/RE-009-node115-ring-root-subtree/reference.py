"""Independent subtree wire images for valid physical rings, including a flush."""
import sys
from pathlib import Path
import blake3
try:
    import msgpack
except ModuleNotFoundError:
    from pip._vendor import msgpack

assert blake3.__version__ == '1.0.8' and msgpack.version == (1, 1, 2)
def value(i):
    return (i * 0x102030405060709 + 0x1020304050607080) % (1 << 64)

def project(capacity, start, count):
    seen = [value((start + i) % capacity) for i in range(count)]
    data = b''.join(word.to_bytes(8, 'little') for word in seen)
    rows = []
    if seen:
        rows.append([0, "0x" + blake3.blake3(data).hexdigest()])
    rows.append([1, "0x" + blake3.blake3(count.to_bytes(8, 'little')).hexdigest()])
    return msgpack.packb(rows, use_bin_type=True).hex()

cases = [(0, 777, 0), (4, 2, 0), (4, 1, 2), (4, 3, 3), (4, 7, 3),
         (4103, 4100, 4095), (4103, 4100, 4096), (4103, 4100, 4097)]
out = ''.join(f'{c} {s} {n} {project(c,s,n)}\n' for c,s,n in cases)
p = Path(__file__).with_name('oracle.tsv')
if sys.argv[1:] == ['--write']:
    p.write_text(out)
assert p.read_text() == out
print('eight complete subtree preimages independently reproduced')
