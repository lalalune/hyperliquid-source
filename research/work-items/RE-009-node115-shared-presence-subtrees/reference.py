"""Derive expected raw reduction trees from logical fields, independent of native offsets."""
import sys
from pathlib import Path
import blake3
try:
    import msgpack
except ModuleNotFoundError:
    from pip._vendor import msgpack

assert blake3.__version__ == '1.0.8' and msgpack.version == (1, 1, 2)
def word(x):
    return x.to_bytes(8, 'little')

def leaf(data):
    return '0x' + blake3.blake3(data).hexdigest()

def wrap(x):
    rows = [] if x is None else [[0, x]]
    return rows + [[1, leaf(word(int(x is not None)))]]

def projection(tag_word, tag_fixed, count):
    a = [[0, leaf(word(0))], [1, leaf(b'')]] if tag_word == 1 else None
    b = leaf(bytes(range(16))) if tag_fixed == 1 else None
    c = None
    if count is not None:
        entries = [(bytes((j+i)%256 for j in range(20)), word(i+1)) for i in range(count)]
        vector = []
        if entries:
            vector.append([0, [[0, leaf(b''.join(a for a, _ in entries))],
                               [1, leaf(b''.join(b for _, b in entries))]]])
        vector.append([1, leaf(word(count))])
        c = [[0,leaf(bytes(range(20)))], [1,leaf(word(0x010203))], [2,vector]]
    return msgpack.packb([[1,wrap(a)], [5,wrap(b)], [6,wrap(c)]],use_bin_type=True).hex()

cases = [(0,0,None), (257,1,0), (1,2,1), (1,1,2), (1,1,1639)]
out = ''.join(projection(*args)+'\n' for args in cases)
p = Path(__file__).with_name('oracle.hex')
if sys.argv[1:] == ['--write']:
    p.write_text(out)
assert p.read_text() == out
print('five complete three-field encodings independently reproduced')
