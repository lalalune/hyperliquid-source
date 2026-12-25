"""Follow the ELF entry through Rust's main wrapper and its callback table."""
from pathlib import Path
from struct import unpack_from, pack_into
from runpy import run_path

base = Path(__file__).resolve().parent.parent/'gcc13-thread-arrays'
b = run_path(str(base/'replay.py'))
Image, run, node = (b[k] for k in ('Image','run','node'))
frames = {int(x[0],16):x for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]
          if (x:=line.split('\t')) and x[0] in
          ('0x1419300','0x2cef8f0','0x292e230','0x292c5c0','0x2c7bb70','0x5c99970','0x2cd8370')}


def dest(pc,raw,p):
    return pc+p+4+unpack_from('<i',raw,p)[0]


def inspect(file,relax,fold):
    target = file==node
    im = Image(file)
    sizes = {}
    if target:
        for k,x in frames.items():
            print('FDE',*x)
            sizes[k] = int(x[1],16)-k
    else:
        for row in run('nm','-S',file).splitlines():
            x = row.split()
            if len(x)==4 and x[2] in ('t','T'):
                sizes[int(x[0],16)] = int(x[1],16)

    def body(pc,n):
        assert sizes[pc]==n
        raw = im.read('.text',pc,n)
        print(hex(pc),raw.hex())
        return raw

    start, = unpack_from('<Q',im.data,24)
    assert start==(0x1419300 if target else im.sym['_start'])
    crt = body(start,38)
    assert crt[24:27]==(b'\x48\x8d\x3d' if relax else b'\x48\x8b\x3d')
    field = dest(start,crt,27)
    main = field if relax else im.rel[field]
    assert main==(0x2cef8f0 if target else im.sym['main'])
    libc = dest(start,crt,33)
    row, = [r.split() for r in run('readelf','-Wr',file).splitlines()
            if 'GLOB_DAT' in r and '__libc_start_main@GLIBC_2.34' in r]
    assert int(row[0],16)==libc and crt[31:33]==b'\xff\x15'
    print('main operand',hex(field),'libc',*row)
    wrapper = body(main,39)
    app,table,got = [dest(main,wrapper,p) for p in (10,21,33)]
    lang = im.rel[got]
    if target:
        assert (app,table,got,lang)==(0x2cd8370,0x6440b48,0x64e6c30,0x5c99970)
    else:
        assert lang==im.symbol('19lang_start_internal')
        assert any(v==app and '4main4main' in k for k,v in im.sym.items())
    print('app',hex(app),sizes[app],'table',hex(table),'GOT',hex(got),'lang',hex(lang),sizes[lang])
    assert im.read('.got',got,8)==bytes(8)
    data = im.read('.data.rel.ro',table,48)
    assert unpack_from('<6Q',data)==(0,8,8,0,0,0)
    assert all(table+p not in im.rel for p in (0,8,16))
    slots = [im.rel[table+p] for p in (24,32,40)]
    print('table',data.hex(),list(map(hex,slots)))
    once,closure,again = slots
    assert closure==again and (once==closure)==fold
    if target:
        assert slots==[0x292e230,0x292c5c0,0x292c5c0]
    else:
        for pc,part in [(once,'FnOnce40call_once'),(closure,'3std2rt10lang_start')]:
            assert any(v==pc and part in k for k,v in im.sym.items())
    first,second = body(once,13),body(closure,13)
    helper = dest(once,first,5)
    assert first[4]==second[4]==232 and helper==dest(closure,second,5)
    if target:
        assert helper==0x2c7bb70
    else:
        assert any(v==helper and '__rust_begin_short_backtrace' in k for k,v in im.sym.items())
    tail = body(helper,5)
    assert tail[1:3]==b'\xff\xd7'
    return [(start,crt,{27:field,33:libc}), (main,wrapper,{10:app,21:table,33:got}),
            (once,first,{5:helper}), (closure,second,{5:helper}), (helper,tail,{})]


def place(raw,addr,fields):
    out = bytearray(raw)
    for p,va in fields.items():
        pack_into('<i',out,p,va-addr-p-4)
    return out


for row in run('readelf','-Wr',run('gcc','-print-file-name=Scrt1.o')).splitlines():
    if 'GOTPCRELX' in row:
        print(row)
ref = inspect(node,True,False)
flags = ['', '--no-relax','--icf=all','--icf=safe']
for flag,file in zip(flags,b['builds'](flags),strict=True):
    folded = flag=='--icf=all'
    linked = inspect(file,flag!='--no-relax',folded)
    for i,((addr,expected,fields),(_,raw,_)) in enumerate(zip(ref,linked)):
        if folded and i==3:
            print('no separate closure destination')
            continue
        if i==0 and flag=='--no-relax':
            print('different MOV/GOT path, no placement')
            continue
        placed = place(raw,addr,fields)
        assert placed==expected
        for p in fields:
            assert place(raw,addr,{**fields,p:fields[p]^1})!=expected
        print(hex(addr),'raw',sum(a==b for a,b in zip(raw,expected)),'placed',len(placed),
              'wrong destinations rejected',list(fields))
