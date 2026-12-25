"""Distinguish blob data errors from integer errors at ClientBlocks return."""
import hashlib
from pathlib import Path
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
prior = HERE.parent / 'attachment-unwind'
if hashlib.sha256((prior/'probe.py').read_bytes()).hexdigest() != (
        'ea371692da95d145f257d4f4914cd3bcfea2b35cfb75a5a09548f7d53aa30d95'):
    raise ValueError('unexpected attachment model')
sys.path.insert(0, str(prior))
from probe import machine, HEAD, HASH, ROW, OUTER, base, require

MAX = (1 << 64)-1
original = base.classify


def classify(mem):
    if mem.read(base.OUT, 8) == 5 and mem.read(base.OUT+8, 1) == 1:
        return 'blob', False
    return original(mem)


def cases(c):
    yield 'missing', b'', c, c, 0, 'short:1'
    for tag, width in [(251, 2), (252, 4), (253, 8)]:
        for k in range(width):
            yield (f'len{width}-{k}', bytes([tag])+bytes(k), c, c, k, f'short:{width-k}')
    for tag, found in [(254, 4), (255, 12)]:
        yield f'bad{tag}', bytes([tag])+b'xy', c, c, 2, f'integer:3:{found}'
    for k in range(3):
        tail = b'\3'+b'abc'[:k]
        yield f'data{k}', tail, c+3, c+3, k, 'blob'
        yield f'limit{k}', tail, c+2, c+3, k, 'limit'
    for extra in (0, 1, c):
        n = MAX-c+extra
        yield (f'carry{extra}', b'\xfd'+n.to_bytes(8,'little')+b'xy', MAX,
               c if extra else MAX, 2, 'limit' if extra else 'blob')
    yield 'ok', b'\3abc', c+3, c+3, 0, 'clients:1'


def record(name, lines):
    path = HERE/name
    data = '\n'.join(lines)+'\n'
    if sys.argv[1:] == ['--record']:
        path.write_text(data)
    else:
        require(data == path.read_text(), name)


def main():
    m = machine()
    rows = ['case\tinput\tlimit\tcharged\tleft\tresult\tencoded\tout_first_11\treleases']
    with patch.object(base, 'classify', classify):
        for n in (1, 2, 3):
            prefix = HEAD + bytes([n]) + ROW*(n-1) + HASH
            cleanup = [(16384+4096*i, size) for i, size in enumerate([3, 40]*(n-1))]
            cleanup += [(12288, 40*n)] + OUTER
            for name, tail, limit, charge, left, result in cases(254+43*(n-1)):
                body = prefix+tail
                row = base.observe(m, body, limit).strip()
                success = result == 'clients:1'
                require(row.split('\t')[2:] == [str(charge), str(left), result,
                        body.hex() if success else '-'], (name, row))
                require(m.trace == ([] if success else [('free', a,b,0) for a,b in cleanup]), name)
                raw = m.memory.bytes_at(base.OUT, 11).hex()
                sizes = ','.join(str(t[2]) for t in m.trace) or '-'
                rows.append(f'{n}-{name}\t{row}\t{raw}\t{sizes}')
    record('vectors.tsv', rows)
    native = [base.DIGEST]
    for entry in (base.READ, base.WRITE, 0x4fbad90, 0x5824840, 0x4e04e90, 0x5824b60, 0x5821250):
        a,b = m.image.exact_fde(entry)
        require(a in m.seen, hex(a))
        native.append(f'FDE {a:#x} {b:#x} '+hashlib.sha256(m.read_code(a,b-a)).hexdigest())
        for pc in sorted(p for p in m.seen if a <= p < b):
            i = m.cache[pc]
            if entry in (0x5824b60, 0x5821250) or i.op in ('call', 'ret'):
                native.append(f'{pc:#x} {i.op} {m.read_code(pc,i.size).hex()}')
    record('native.txt', native)
    print('RE-012 #115', base.DIGEST, len(rows)-1, 'interpreted replies')


if __name__ == '__main__':
    main()
