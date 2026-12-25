"""Offline #115 ClientBlocks attachment failures. Run from repository root."""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
assert hashlib.sha256((HERE.parent / 'compare.py').read_bytes()).hexdigest() == (
    'e07eee8f6179c2a91d654508958dc9c9c31752e595cf8911988c349260c115c5')
sys.path.insert(0, str(HERE.parent))
from compare import CertificateMachine, PREFIX, qc, base, require
from compare import RDI, RSI, RDX
HEAD = PREFIX + b'\0' + qc() + b'\0'
HASH = bytes(range(32))
ROW = HASH + b'\3abc'


class Attach(CertificateMachine):
    def run(self, entry, args, stack=()):
        if entry == base.READ:
            self.real |= {0x5a4fc50, 0x5a59df0}
            self.trace = []

            def free(vm):
                self.trace.append(('free', vm.regs[RDI]-base.HEAP_BASE, vm.regs[RSI], vm.regs[RDX]))

            self.slots[0x635DE30] = free
        return super().run(entry, args, stack)

LINKS = {0x64e4f98: 0x5a8d7c0, 0x64e4cb8: 0x5a8e7c0}
OUTER = [(8192, 872), (4096, 16)]


def machine():
    m = Attach()
    rel = m.image.relative()
    for slot, target in LINKS.items():
        require(rel[slot] == target, hex(slot))
        m.real.add(target)
        m.memory.statics[slot] = target
    return m


def cases():
    yield 'count', b'', 214, 214, 0, 'short:1', OUTER
    for n in (1, 2, 3):
        prefix = bytes([n]) + ROW*(n-1)
        reserve = 214 + 40*n
        yield f'gate{n}', prefix + ROW, reserve-1, reserve, 36*n, 'limit', OUTER
        for cut in range(32):
            cleanup = [(4096*(4+2*i), 3) for i in range(n-1)]
            cleanup = [item for a, b in cleanup for item in ((a, b), (a+4096, 40))]
            yield (f'hash{n}-{cut}', prefix + HASH[:cut], 4096, 246+43*(n-1), cut,
                   f'short:{32-cut}', cleanup + [(12288, 40*n)] + OUTER)
        end = reserve + 3*n
        yield f'ok{n}', prefix + ROW, end, end, 0, 'clients:1', []


def record(name, lines):
    path = HERE / name
    data = '\n'.join(lines)+'\n'
    if sys.argv[1:] == ['--record']:
        path.write_text(data)
    else:
        require(data == path.read_text(), name)


def main():
    m = machine()
    rows = ['case\tinput\tlimit\tcharged\tleft\tresult\tencoded\treleases_offset:size']
    for name, tail, limit, charge, left, result, cleanup in cases():
        body = HEAD + tail
        row = base.observe(m, body, limit).strip()
        require(row.split('\t')[2:] == [str(charge), str(left), result,
                body.hex() if result == 'clients:1' else '-'], (name, row))
        require(m.trace == [('free', a, b, 0) for a, b in cleanup], (name, m.trace))
        rows.append(name+'\t'+row+'\t'+(','.join(f'{a}:{b}' for a, b in cleanup) or '-'))
    native = [base.DIGEST] + [f'RELATIVE {k:#x} {v:#x}' for k, v in LINKS.items()]
    for entry in (base.READ, base.WRITE, 0x4fbad90, 0x5824840, 0x4e04e90, 0x5821430,
                  *LINKS.values(), 0x5a4fc50, 0x5a59df0):
        a, b = m.image.exact_fde(entry)
        require(a in m.seen, hex(a))
        native.append(f'FDE {a:#x} {b:#x} ' + hashlib.sha256(m.read_code(a, b-a)).hexdigest())
        if entry in (base.READ, base.WRITE):
            continue
        for pc in sorted(p for p in m.seen if a <= p < b):
            i = m.cache[pc]
            native.append(f'{pc:#x} {i.op} {m.read_code(pc,i.size).hex()}')
    record('vectors.tsv', rows)
    record('native.txt', native)
    print(base.DIGEST, 'interpreted replies', len(rows)-1)


if __name__ == '__main__':
    main()
