"""Static RPC vector entry. No execution of the captured ELF."""
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rpc-pair-stores"))
from check import X, rpc, wide, cold

parent = rpc.parents[1]
vector = 0x5824f20
entries = {parent, vector, rpc.reader, rpc.slow, wide, cold, rpc.helper}
direct = {0x5aac7d5: rpc.reader, 0x5aac941: rpc.reader,
          0x5aac979: vector, 0x5824f3c: wide}
maximum = (1 << 64) - 1


def trace(wire, limit, prior, patch=None, setup=None):
    cpu = X.Machine(rpc.img, patch)
    cpu.real = entries.copy()
    mem = cpu.memory
    mem.statics.update(rpc.links)
    out, state, buf = [X.HEAP_BASE+i*256 for i in (1, 2, 3)]
    mem.put_bytes(out, b'\xa5'*128)
    mem.put_bytes(buf, wire)
    mem.put_bytes(state, struct.pack('<5Q', 1, limit, buf, len(wire), prior))
    if setup:
        setup(cpu, state)
    cpu.run(parent, {X.RDI: out, X.RSI: state})
    if patch is None:
        rpc.visited.update(cpu.seen)
    ptr, left, charge = struct.unpack('<3Q', mem.bytes_at(state+16, 24))
    assert ptr+left == buf+len(wire)
    assert direct.keys() <= cpu.seen
    result = mem.bytes_at(out, 40)
    if mem.read(out, 8) == 3:
        assert struct.unpack('<5Q', result) == (3, 0, 0, 8, 0)
        detail = ('ok', 0)
    else:
        assert mem.read(out, 8) == 5
        detail = {0: (0, mem.read(out+16, 8)), 2: (2,), 3: (3, *result[9:11])}[result[8]]
    return left, charge, *detail


def evidence(extra=(), calls=None):
    windows = {}
    for group in ('transport', 'serialization'):
        path = Path('research/byte-windows/fp-'+group+'.json')
        windows.update({w['start']: w for w in json.loads(path.read_text())['windows']})
    pending = rpc.visited.copy()
    for start in sorted(entries.union(extra)):
        _, end = rpc.img.exact_fde(start)
        off = rpc.img.offset(start)
        body = rpc.img.blob[off:off+end-start]
        print('FDE', hex(start), hex(end), len(body), hashlib.sha256(body).hexdigest())
        if start in windows:
            row = windows[start]
            src = row['source']
            assert end == row['end'] and src['encoding'] == 'binary'
            offset = src.get('offset', 0)
            assert body == Path(src['path']).read_bytes()[offset:offset+len(body)]
            assert hashlib.sha256(body).hexdigest() == src['body_sha256']
            print('raw match', len(body), src)
        else:
            assert start in extra
        for op in rpc.md.disasm(body, start):
            if op.address not in pending:
                continue
            pending.remove(op.address)
            print(hex(op.address), op.bytes.hex(), (op.mnemonic+' '+op.op_str).rstrip())
            if op.mnemonic != 'call':
                continue
            if op.address in direct:
                assert op.operands[0].imm == direct[op.address]
            elif calls and op.address in calls:
                calls[op.address](op)
            else:
                slot = op.address+op.size+op.operands[0].mem.disp
                assert rpc.rel[slot] == rpc.links[slot] and rpc.rel[slot] in entries
                print('RELATIVE', hex(slot), hex(rpc.rel[slot]))
    assert not pending, pending


if __name__ == '__main__':
    rows, traces = [], []

    def case(tail, limit, prior, expected):
        wire = bytes.fromhex('0000'+tail)
        actual = trace(wire, limit, prior)
        assert actual == expected, (tail, limit, prior, actual, expected)
        rows.append(f'{limit} {prior} {wire.hex()}')
        traces.append(' '.join(map(str, actual)))

    tails = [('', (0, 1))]
    for marker, width in [(251, 2), (252, 4), (253, 8)]:
        for n in range(width):
            tails.append((f'{marker:x}'+'55'*n, (0, width-n)))
    for marker, found in [(254, 4), (255, 12)]:
        for n in (1, 8, 9, 17):
            tails.append((f'{marker:x}'+'55'*(n-1), (3, 3 if n < 9 else 2, found)))
    for tail, error in tails:
        size = len(tail)//2
        case(tail, 16, 0, (size-int(0 < size < 9), 16, *error))
        case(tail, 15, 0, (size, 16, 2))
        case(tail, maximum, maximum-15, (size, maximum-7, 2))

    for marker, width in [('', 1), ('fb', 2), ('fc', 4), ('fd', 8)]:
        for n in [0, 1, 2, 250, 251, 65535, 65536, 65537, (1<<60)-2,
                  (1<<60)-1, 1<<60, (1<<60)+1, maximum]:
            if n >= 1 << (8*width) or (not marker and n > 250):
                continue
            tail = marker+n.to_bytes(width, 'little').hex()+'abcd'
            for prior in (0, 1, maximum-16):
                total = prior+16+16*n
                if not n:
                    case(tail, total, prior, (2, total, 'ok', 0))
                else:
                    case(tail, min(maximum, total-1), prior,
                         (2, total if total <= maximum else prior+16, 2))
    rpc.compare(rows, traces)
    evidence()
    for site, old, new, tail in [(0x5824f69, 4, 5, '02'),
                                  (0x5824f60, 60, 59, 'fd0000000000000008'),
                                  (0x5824f84, 2, 0, '01')]:
        assert rpc.img.blob[rpc.img.offset(site)] == old
        wire = bytes.fromhex('0000'+tail)
        a = trace(wire, 16, 0)
        b = trace(wire, 16, 0, {site: new})
        assert a != b
        print('rejected', hex(site), old, new, wire.hex(), a, b)
