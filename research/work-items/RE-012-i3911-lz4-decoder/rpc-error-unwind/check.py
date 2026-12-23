"""Static x86-64 zPLR records and cleanup routing in the RPC error link."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
from struct import unpack_from, pack

with redirect_stdout(StringIO()) as buf:
    g = runpy.run_path(str(Path(__file__).resolve().parents[1]/'rpc-error-cleanup/check.py'))['g']
for line in buf.getvalue().splitlines():
    if line.startswith(('pyelftools','node115','code raw/placed')):
        print(line)
node = g['node']


def uleb(data, pos):
    value = 0
    for shift in range(0,35,7):
        b = data[pos]
        pos += 1
        value |= (b & 127) << shift
        if b < 128:
            return value,pos
    raise ValueError('oversized field')


def table(im, addr, length):
    sec = im.section('.gcc_except_table')
    off = addr-sec['sh_addr']
    assert 0 <= off < sec['sh_size']
    data = sec.data()[off:off+64]
    assert data[:2] in (b'\xff\xff',b'\xff\x9b')
    typed = data[1] == 0x9b
    pos = 3 if typed else 2
    assert data[pos] == 1
    size,pos = uleb(data,pos+1)
    end = pos+size
    rows = []
    while pos < end:
        row = []
        for _ in range(4):
            field,pos = uleb(data,pos)
            row.append(field)
        start,n,pad,action = row
        assert 0 < n <= length-start and pad < length
        assert not rows or start >= sum(rows[-1][:2])
        assert action in (0,int(typed))
        rows.append(tuple(row))
    assert pos == end
    if typed:
        # Negative filter at action 1, alignment and empty list.
        assert end+3 == 3+data[2] and data[end:end+4] == b'\x7f'+bytes(3)
        end += 4
    print('LSDA',hex(addr),data[:end].hex(),rows)
    return data[:end],rows


def record(im, a):
    def read(va,n):
        return im.read(va,n,'.eh_frame')
    f = im.fde[a]
    size,back,pc,n = unpack_from('<IIiI',read(f,16))
    assert f+8+pc == a and n == len(im.body(a))
    raw = read(f,size+4)
    c = f+4-back
    cie = read(c,32)
    assert cie[:19] == bytes.fromhex('1c00000000000000017a504c5200017810079b')
    assert cie[23:25] == b'\x1b\x1b' and raw[16] == 4
    slot = c+19+unpack_from('<i',cie,19)[0]
    dest,va,rela = im.rel[slot]
    assert rela == pack('<QQq',slot,8,dest)
    if im is node:
        assert dest == 0x5cad7b0
    else:
        assert dest == im.section('.symtab').get_symbol_by_name('rust_eh_personality')[0]['st_value']
    l = f+17+unpack_from('<i',raw,17)[0]
    print('CIE',hex(c),cie.hex(),'personality',hex(va),rela.hex())
    print('FDE',hex(a),hex(f),raw.hex())
    data,rows = table(im,l,n)
    return raw,cie,data,rows,(f,c,a,l,slot)


def check(src,starts):
    ctor, = [s['st_value'] for s in src.section('.symtab').iter_symbols()
             if '9construct17h' in s.name]
    totals = [0,0,0,0]
    for a,b in zip([ctor,starts[0],starts[4],src.dest(starts[0]+18)],
                   [0x4775d40,0x477a940,0x477aa80,0x47795c0]):
        x,ci,data,rows,_ = record(src,a)
        y,cj,target,actual,(f,c,pc,l,slot) = record(node,b)
        assert data == target and rows == actual
        assert ci[:19]+pack('<i',slot-c-19)+ci[23:] == cj
        pads = [(start,pad,action) for start,n,pad,action in rows if pad]
        expected = {
            0x4775d40: [(124,142,0),(157,170,1)],
            0x47795c0: [(77,253,0),(125,212,0),(229,247,1),(261,310,1)]
        }.get(b,[(17,45,0)])
        assert pads == expected
        calls = {0x4775d40:[134,157],0x47795c0:[77,125,237,269]}.get(b,[17])
        for call,(start,pad,action) in zip(calls,pads,strict=True):
            width = 6 if call == 134 else 5
            assert any(t == start and t <= call and call+width <= t+n for t,n,_,_ in rows)
            assert node.read(b+call,width-4) == (b'\xff\x15' if width == 6 else b'\xe8')
            to = node.dest(b+call+width-4)
            assert to == (0x64df490 if width == 6 else
                          0x477c5f0 if b == 0x47795c0 else 0x47795c0)
            if action:
                assert node.read(b+pad,2) == b'\xff\x15' and node.dest(b+pad+2) == 0x64df4c0
            print('call/target/pad/action',hex(b+call),hex(to),hex(b+pad),action,
                  node.read(b+pad,6).hex())
        # Keep the size mismatch visible. Only compare within equal extents.
        if b == 0x4775d40:
            assert len(x) == 44 and len(y) == 40
            assert x[21:] == y[21:]+bytes(4)
        else:
            assert len(x) == len(y)
            placed = (x[:4]+pack('<Ii',f+4-c,pc-f-8)+x[12:17]
                      +pack('<i',l-f-17)+x[21:])
            assert placed == y
            assert placed[:17]+pack('<i',l-f-16)+placed[21:] != y
            totals[0] += sum(u == v for u,v in zip(x,y))
            totals[1] += len(y)
        for i in range(len(data)):
            assert data[:i]+bytes([data[i]^1])+data[i+1:] != target
        totals[2] += len(data)
        totals[3] += len(y)-21
    print('FDE raw/placed, LSDA, common CFI bytes',totals)
    return totals


assert check(g['first'],g['starts']) == check(g['second'],g['other'])
