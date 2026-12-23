"""Resolve both operands of the decoder From twin and its unwind record."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from struct import pack, unpack_from
import runpy

with redirect_stdout(StringIO()) as log:
    g = runpy.run_path(str(Path(__file__).resolve().parents[1]/'rpc-error-dispatch/check.py'))
for line in log.getvalue().splitlines():
    if line.startswith(('pyelftools','node115','call','prefix')):
        print(line)
node = g['node']
b = 0x4775f10
twin = 0x14cc950
capture = 0x64e00b8
ctor = 0x4775d40
assert node.dest(twin+20) == node.dest(b+20) == capture
assert node.dest(twin+31) == 0x14cc1b0
assert node.dest(b+31) == ctor
for entry in (b,twin):
    body = node.body(entry)
    to = node.dest(entry+31)
    print('target',hex(entry),body.hex(),hex(to),node.body(to)[:64].hex())
    assert len(body) == 43
    assert body[:20]+body[24:31]+body[35:] == node.body(b)[:20]+node.body(b)[24:31]+node.body(b)[35:]
assert node.read(ctor+59,5) == bytes.fromhex('bf50000000')
assert bytes.fromhex('bf48000000') in node.body(0x14cc1b0)[:60]
assert node.dest(ctor+8) == 0x6496b38
assert node.rel[capture][0] == 0x5c8afb0
print('capture',hex(node.rel[capture][1]),node.rel[capture][2].hex())


def frame(im,a):
    f = im.fde[a]
    raw = im.read(f,40,'.eh_frame')
    size,back,pc,n,aug = unpack_from('<IIiIB',raw)
    assert (size,f+8+pc,n,aug) == (36,a,43,0)
    c = f+4-back
    cie = im.read(c,24,'.eh_frame')
    assert cie[8:12] == b'\x01zR\0'
    print('frame',hex(f),raw.hex(),hex(c),cie.hex())
    return f,c,raw,cie


f,c,target,cie = frame(node,b)
for im in (g['first'],g['second']):
    print('link',im.sha)
    syms = im.section('.symtab')
    a, = [s['st_value'] for s in syms.iter_symbols() if 'anyhow' in s.name and '4from17h' in s.name]
    kind,name = im.fields[a+20]
    assert kind == 9 and name.endswith('9Backtrace7capture')
    slot = im.dest(a+20)
    dest,va,rel = im.rel[slot]
    assert dest == syms.get_symbol_by_name(name)[0]['st_value']
    print('source capture',hex(va),rel.hex(),len(im.body(dest)),len(node.body(0x5c8afb0)))
    assert len(im.body(dest)) == 306 and len(node.body(0x5c8afb0)) == 412
    assert im.fields[a+31][0] == 4 and '9construct17h' in im.fields[a+31][1]
    assert im.dest(a+31) == syms.get_symbol_by_name(im.fields[a+31][1])[0]['st_value']
    assert im.dest(im.dest(a+31)+8) == im.dest(next(s['st_value'] for s in syms.iter_symbols()
        if '9construct17h' in s.name)+8)
    print('code raw/placed',g['compare'](im,a,b,{20:capture,31:ctor}))
    wrong = pack('<i',node.dest(twin+31)-b-35)
    assert wrong != node.read(b+31,4)
    _,_,raw,source_cie = frame(im,a)
    assert source_cie == cie
    placed = raw[:4]+pack('<Ii',f+4-c,b-f-8)+raw[12:]
    assert placed == target
    for k in range(len(placed)):
        assert placed[:k]+bytes([placed[k]^1])+placed[k+1:] != target
    print('FDE raw/placed',sum(x==y for x,y in zip(raw,target)),len(placed))
