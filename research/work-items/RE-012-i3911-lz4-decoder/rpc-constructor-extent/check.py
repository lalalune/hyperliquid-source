"""Compare the decoder -> From -> construct chain and complete zPLR records."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import runpy
from struct import pack, unpack_from
import sys

root = Path(__file__).resolve().parents[1]
with redirect_stdout(StringIO()) as buf:
    uw = runpy.run_path(str(root/'rpc-error-unwind/check.py'))
g = uw['g']
node = g['node']
print('node115',node.sha)
rec, = json.loads((root/'records.json').read_text(encoding="utf-8"))['records']
bindings = {v['offset']:v['target_operand'] for v in rec['bindings']}
assert len(bindings) == 46
decode, convert, ctor = 0x477f8c0,0x4775f10,0x4775d40
assert node.dest(decode+1804) == convert and node.dest(convert+31) == ctor
prefix = g['first']
isolated, = [s['st_value'] for s in prefix.section('.symtab').iter_symbols()
             if '9construct17h' in s.name]
assert len(uw['record'](prefix,isolated)[0]) == 44


def record(im,a):
    if len(im.body(a)) == 176:
        return uw['record'](im,a)
    f = im.fde[a]
    raw = im.read(f,84,'.eh_frame')
    size,back,delta,n,aug,disp = unpack_from('<IIiIBi',raw)
    assert (size,f+8+delta,n,aug) == (80,a,2658,4)
    c,l = f+4-back,f+17+disp
    cie = im.read(c,32,'.eh_frame')
    slot = c+19+unpack_from('<i',cie,19)[0]
    section = im.section('.gcc_except_table')
    off = l-section['sh_addr']
    data = section.data()[off:off+68]
    assert data == bytes.fromhex(rec['source_fde']['sites']['bytes'])
    print('decoder',hex(f),raw.hex(),hex(l),data.hex(),hex(c),cie.hex(),im.rel[slot][2].hex())
    return raw,cie,data,None,(f,c,a,l,slot)


def unwind(im,a,b):
    x,ci,data,rows,(_,_,_,_,source_slot) = record(im,a)
    y,cj,target,actual,(f,c,pc,l,slot) = record(node,b)
    assert data == target and rows == actual
    assert len(x) == len(y) == (40 if b == ctor else 84)
    assert im.rel[source_slot][0] == im.section('.symtab').get_symbol_by_name(
        'rust_eh_personality')[0]['st_value']
    assert node.rel[slot][0] == 0x5cad7b0 and slot == 0x64efa28
    assert ci[:19]+pack('<i',slot-c-19)+ci[23:] == cj
    placed = x[:4]+pack('<Ii',f+4-c,pc-f-8)+x[12:17]+pack('<i',l-f-17)+x[21:]
    assert placed == y
    for k in range(len(y)):
        assert placed[:k]+bytes([placed[k]^1])+placed[k+1:] != y
    print('FDE raw/placed',sum(i==j for i,j in zip(x,y)),len(y),'LSDA',len(data))


def leaf(im,a):
    def frame(image,pc):
        f = image.fde[pc]
        raw = image.read(f,40,'.eh_frame')
        size,back,delta,n,aug = unpack_from('<IIiIB',raw)
        assert (size,f+8+delta,n,aug) == (36,pc,43,0)
        c = f+4-back
        cie = image.read(c,24,'.eh_frame')
        print('leaf',hex(f),raw.hex(),hex(c),cie.hex())
        return raw,cie,f,c
    x,ci,_,_ = frame(im,a)
    y,cj,f,c = frame(node,convert)
    assert ci == cj and ci[8:12] == bytes.fromhex('017a5200')
    assert x[:4]+pack('<Ii',f+4-c,convert-f-8)+x[12:] == y
    print('leaf raw/placed',sum(i==j for i,j in zip(x,y)),len(y))


def compare(path):
    im = g['Image'](path)
    print(path.parent.parent.name,path.parent.name,im.sha)
    syms = im.section('.symtab')
    d, = [s['st_value'] for s in syms.iter_symbols() if '14decompress_lz4' in s.name]
    assert len(im.body(d)) == 2658
    v = im.dest(d+1804)
    t = im.dest(v+31)
    assert im.read(d+1803,1) == im.read(v+30,1) == b'\xe8'
    im.fields = {}
    for r in im.section('.rela.text').iter_relocations():
        p = r['r_offset']
        sym = syms.get_symbol(r['r_info_sym'])
        im.fields[p] = r['r_info_type'],sym.name
        if p in (d+1804,v+31):
            assert r['r_info_type'] == 4
            dest = sym['st_value']+r['r_addend']+4
            print('chain',hex(p),hex(sym['st_value']),r['r_addend'],hex(dest))
            assert dest == im.dest(p)
            key = '4from17h' if p == d+1804 else '9construct17h'
            assert any(s['st_value'] == dest and key in s.name for s in syms.iter_symbols())
    assert [(o,im.fields[d+o][0]) for o in sorted(bindings)] == [
        (r['offset'],r['kind']) for r in rec['bindings']]
    for a,b,fields in [(d,decode,bindings),(v,convert,{20:0x64e00b8,31:ctor}),
                       (t,ctor,g['construct'])]:
        print('code raw/placed',g['compare'](im,a,b,fields))
        if b != convert:
            unwind(im,a,b)
        else:
            leaf(im,a)
    return im.sha


for variant in ('triple','quad'):
    first,second = [compare(Path(sys.argv[1])/side/variant/'decoder') for side in ('first','second')]
    assert first == second
