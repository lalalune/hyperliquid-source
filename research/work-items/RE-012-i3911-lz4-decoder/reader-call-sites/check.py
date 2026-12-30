"""Place the two reader FDEs and map compiled call sites to cleanup entries."""
from pathlib import Path
from struct import pack, unpack_from
import json
import runpy
import capstone

if not __debug__:
    raise RuntimeError("assertions required")
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print('capstone', capstone.__version__)


def sites(data):
    pos = 2

    def field():
        nonlocal pos
        result = 0
        for shift in range(0, 32, 7):
            v = data[pos]
            pos += 1
            result |= (v & 127) << shift
            if v < 128:
                return result
        raise ValueError('oversize field')

    assert data[:2] == b'\xff\x9b'
    end = field() + pos
    assert end == len(data)-4 and field() == 1
    limit = field() + pos
    rows = []
    while pos < limit:
        lo, size, pad, action = [field() for _ in range(4)]
        assert size and (not rows or rows[-1][1] <= lo)
        assert action in (0, 1)
        rows.append((lo, lo+size, pad, action))
    assert pos == limit and data[pos:] == b'\x7f' + bytes(5)
    return rows


def check(k):
    p = Path('research/work-items/RE-006-i3911-transport-dec24-'+k)
    m = runpy.run_path(str(p/'verify.py'))
    if 'base' in m:
        m = vars(m['base'])
    nat = m['Native']()
    nat.facts()
    im = nat.im
    print(k, m['sha'](im.blob))
    (a, body, refs, constants), = m['load']()
    native = nat.bodies[a]
    _, forward = m['verify_body'](nat, a, native, body, refs)
    m['verify_constants'](nat, a, forward, constants)
    obj = json.loads((Path('work/polls3911')/(k+'.json')).read_text(encoding="utf-8"))
    frame = nat.frames[a]
    f, l = frame['fde'], frame['lsda']
    x = bytes.fromhex(obj['fde_hex'])
    y = im.read(f, len(x))
    c = f + 4 - unpack_from('<I', y, 4)[0]
    assert c == 0x103d604 and len(x) == 84
    slot = c+19+unpack_from('<i', im.read(c,32),19)[0]
    assert slot == 0x64efa28 and nat.relative[slot] == 0x5cad7b0
    placed = x[:4]+pack('<Ii',f+4-c,a-f-8)+x[12:17]+pack('<i',l-f-17)+x[21:]
    assert placed == y
    table = bytes.fromhex(obj['lsda_hex'])
    actual = im.read(l, len(table))
    assert table == actual
    print('FDE', hex(f), x.hex(), y.hex(), 'equal raw/placed',
          sum(u == v for u,v in zip(x,y)), len(y))
    print('LSDA', hex(l), len(table), table.hex())
    rows = sites(table)
    ins = {i.address:i for i in md.disasm(native,0)}
    assert sum(i.size for i in ins.values()) == len(body)
    assert all(lo in ins and (hi in ins or hi == len(body)) and pad in ins
               for lo,hi,pad,_ in rows)
    calls = {}
    for pc,i in ins.items():
        if i.mnemonic == 'call':
            matches = [r for r in rows if r[0] < pc+i.size and pc < r[1]]
            if not matches:
                dest = a+pc+i.size+unpack_from('<i', i.bytes, 2)[0]
                assert dest in (0x64df598,0x64df4a0,0x64df4c0)
                print(hex(a+pc), i.bytes.hex(), 'gap', hex(dest))
                calls[pc] = None
                continue
            row, = matches
            assert row[0] <= pc and pc+i.size <= row[1]
            calls[pc] = row
            print(hex(a+pc), i.bytes.hex(), row, hex(a+row[2]) if row[2] else '-')
    print('instructions/rows/calls/gaps/local',len(ins),len(rows),len(calls),
          list(calls.values()).count(None), sum(bool(r and r[2]) for r in calls.values()))
    for name, dest in [('decode_block',0x64e7790),('Compression6record',0x64e7798)]:
        r, = [r for r in refs if name in r['symbol']]
        pc = r['offset']-2
        assert ins[pc].bytes == b'\xff\x15'+pack('<i',dest-a-pc-6)
        assert calls[pc][2] and nat.relative[dest] in nat.frames
        print(name,hex(a+pc),hex(nat.relative[dest]),hex(a+calls[pc][2]))
    for raw,target in [(placed,y),(table,actual)]:
        for n in range(len(raw)):
            assert raw[:n]+bytes([raw[n]^1])+raw[n+1:] != target
    print('rejected flips', len(y)+len(table))


for kind in ('frame-poll','listener-frame-poll'):
    check(kind)
