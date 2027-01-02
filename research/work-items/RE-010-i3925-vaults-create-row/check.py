"""RE-010 #3925. Static creation comparison at ELF VA 0x366a620."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/RE-010-i3925-vaults-create-row'
WORK = Path('research/work-items')
lib = runpy.run_path(str(WORK/'RE-010-i3925-vaults-visitors/check.py'))
v, reg, extents, frame, read, refs, relative, masked, hits, place, one = (
    lib[k] for k in 'v reg extents frame read refs relative masked hits place one'.split())
A, N = 0x366a620, 1649
BIN = 'hl_i3925_subacct_abi'
ROLES = ('scale get derive config hash probe free free validate put key rows clone grow '
         'config config table once_loc once assertion location panic free free resume').split()
# Prior call graph from RE-001-i3925-subaccount-create-ownership. Direct
# targets are VAs, indirect targets are resolved implementations.
DIRECT = dict(get=0x4716880,hash=0x4717440,probe=0x3ed25b0,validate=0x366b350,
              put=0x47159b0,key=0x47177c0,rows=0x4717bc0,resume=0x63f0a50)
INDIRECT = dict(derive=0x366aca0,free=0x635de30,clone=0x141e750,grow=0x43bbb80,
                once=0x5c87d50,panic=0x1680e60)
SYMBOLS = dict(get='3get17',derive='new_sub_account_user',hash='4hash17',
               probe='get_index_of',free='_rjem_sdallocx',validate='validate_name',
               put='3put17',key='3key17',rows='4rows17',clone='5clone17',
               grow='grow_one',once='Once4call',panic='panicking5panic',resume='_Unwind_Resume')


def build(out):
    path = out/'x86_64-unknown-linux-gnu/release'
    mem = (path/BIN).read_bytes()
    fs = extents(mem)
    tab = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    syms = [s for s in tab.iter_symbols() if s['st_info']['type']=='STT_FUNC' and s['st_size']]
    main, = [s for s in syms if 'create_sub_account' in s.name]
    q = main['st_value']
    assert main['st_size']==N==fs[q]['end']-q
    objects = []
    for f in sorted((path/'deps').glob(BIN+'-*.'+BIN+'-*.'+BIN+'.*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(f.read_bytes()))
        table = obj.get_section_by_name('.symtab')
        for s in table.get_symbol_by_name(main.name) or []:
            if s['st_size']:
                objects.append((obj,table,s))
    (obj,table,s), = objects
    sec = obj.get_section(s['st_shndx'])
    assert s['st_size']==sec.data_size==N and not s['st_value']
    body = sec.data()
    slots = []
    for r,role in zip(obj.get_section_by_name('.rela'+sec.name).iter_relocations(),ROLES,strict=True):
        sym = table.get_symbol(r['r_info_sym'])
        symbol = sym.name or obj.get_section(sym['st_shndx']).name
        assert SYMBOLS.get(role,'') in symbol
        kind = r['r_info_type']
        assert kind==(4 if role in DIRECT else 9 if role in INDIRECT else 2)
        assert r['r_addend']==(20 if r['r_offset'] in (0x110,0x5de) else -4)
        slots.append(dict(offset=r['r_offset'],role=role,symbol=symbol,kind=kind,addend=r['r_addend']))
    assert len(set(r['symbol'] for r in slots))==len(set(ROLES))
    local = destinations(mem,q,slots)
    assert place(body,slots,q,local)==read(mem,q,N)
    return mem,fs,q,body,slots


def destinations(mem,start,slots):
    dest = {}
    for r in slots:
        x = relative(mem,start+r['offset'])-4-r['addend']
        assert dest.setdefault(r['role'],x)==x
    return dest


def predict(data,fs):
    assert read(data,A,N)==bytes(N)
    rel = refs(data)
    assert fs[0x285c7e0]['end']==0x285d19b
    assert read(data,0x285cbb8,2)==b'\xff\x15' and rel[relative(data,0x285cbba)]==A
    got = {k:one(a for a,b in rel.items() if b==val and a>=0x64df000 and a<0x64f0000)
           for k,val in INDIRECT.items() if k!='grow'}
    got['grow'] = one(relative(data,a+2) for a in (0x2678cdd,0x38a28fd,0x58c8530))
    assert rel[got['grow']]==rel[0x64e5f90]==INDIRECT['grow']
    assert read(data,0x63f0a50,2)==b'\xff\x25' and relative(data,0x63f0a52)==0x64ee178
    assert relative(data,DIRECT['get']+0x6d)==DIRECT['hash']
    scale = relative(data,0x44d941e)
    cfg = relative(data,0x44aa374)-24
    assert read(data,cfg,32)==struct.pack('<4Q',0,0,0,3) and rel[cfg]==0x1568de0
    tbl,loc = (relative(data,x) for x in (0x1500b4b,0x1500b52))
    assert read(data,tbl,40)==struct.pack('<5Q',0,8,8,0,0)
    assert [rel[tbl+i] for i in (24,32)]==[0x1568980,0x155fd80]
    assert read(data,loc+8,16)==struct.pack('<QII',76,219,20)
    assert read(data,rel[loc],76).endswith(b'/library/std/src/sync/once.rs')
    msg = b'assertion failed: self.sub_account_to_master.insert(sub_account_user, user).is_none()'
    ro = ELFFile(io.BytesIO(data)).get_section_by_name('.rodata')
    assert ro.data().count(msg)==1
    location = one(a for a,b in rel.items() if b==0x44ad8a and
                   read(data,a+8,16)==struct.pack('<QII',21,75,13))
    assert read(data,rel[location],21)==b'l1/src/sub_account.rs'
    return dict(**DIRECT,**got,scale=scale,config=cfg,table=tbl,once_loc=loc,
                assertion=ro['sh_addr']+ro.data().index(msg),location=location)


def unwind(mem,src,data,dst):
    c = bytearray(frame(mem,src,'cie'))
    f = bytearray(frame(mem,src,'fde'))
    for image,r in ((data,dst),(mem,src)):
        base = r['fde']
        assert base+4-struct.unpack('<I',read(image,base+4,4))[0]==r['cie']
        assert relative(image,base+8)-4==r['start']
        assert relative(image,base+17)-4==r['lsda']
    personality = relative(data,dst['cie']+19)-4
    assert refs(data)[personality]==0x5cad7b0 and c[18]==0x9b and f[16]==4
    struct.pack_into('<i',c,19,personality-dst['cie']-19)
    struct.pack_into('<Ii',f,4,dst['fde']+4-dst['cie'],A-dst['fde']-8)
    struct.pack_into('<i',f,17,dst['lsda']-dst['fde']-17)
    lsda = read(mem,src['lsda'],45)
    assert lsda[:4]==bytes.fromhex('ffff0129') and lsda==read(data,dst['lsda'],45)
    assert c==frame(data,dst,'cie') and f==frame(data,dst,'fde')
    return dict(cie=c.hex(),fde=f.hex(),lsda=lsda.hex(),personality=personality)


def compare_helpers(root,mem,data,helpers):
    # Re-read compiler sections for every equal-size callee. Identical
    # lengths alone give no evidence about instructions or destinations.
    tab = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    wanted = {s.name:k for k,h in helpers.items() if h['source_size']==h['target_size']
              for s in tab.iter_symbols() if s['st_value']==h['source'] and s['st_size']==h['source_size']}
    path = root/'x86_64-unknown-linux-gnu/release/deps'
    for f in sorted(path.glob(BIN+'-*.rcgu.o')):
        blob = f.read_bytes()
        if not blob.startswith(b'\x7fELF') or not any(k.encode() in blob for k in wanted):
            continue
        obj = ELFFile(io.BytesIO(blob))
        syms = obj.get_section_by_name('.symtab')
        for name,k in wanted.items():
            for s in syms.get_symbol_by_name(name) or []:
                if not s['st_size']:
                    continue
                h = helpers[k]
                n = h['source_size']
                sec = obj.get_section(s['st_shndx'])
                assert s['st_size']==sec.data_size==n and not s['st_value']
                rela = obj.get_section_by_name('.rela'+sec.name)
                rs = []
                for r in rela.iter_relocations() if rela else ():
                    assert r['r_info_type'] in (2,4,9)
                    rs.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend']))
                assert masked(sec.data(),rs,read(mem,h['source'],n))
                diff = [i for i,(a,b) in enumerate(zip(sec.data(),read(data,h['target'],n)))
                        if a!=b and i not in v.mask_of(rs)]
                h.update(symbol=name,fields=rs,object_sha256=v.sha(sec.data()),outside_differences=diff)
    for role,h in helpers.items():
        if h['source_size']==h['target_size']:
            print(role,'helper fields',len(h['fields']),'outside differences',len(h['outside_differences']))


def register(files):
    assert HERE==Path(PACKET).resolve()
    identity = 'node115-i3925-vaults-create-row-366a620'
    digest = v.sha(files['placed.bin'])
    source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=0,length=N,body_sha256=digest)
    row = dict(id=identity,target='node115',component='vaults',start=A,end=A+N,
               label='SubAccountTracker creation and append (0x366a620)',
               target_body_sha256=digest,source=source,evidence=PACKET+'/records.json',
               source_kind='Independent Rust 1.95.0 with 25 compiler relocation fields placed',
               boundary_basis='Complete .text FDE and STT_FUNC, caller GOT, CIE and LSDA replay')
    for w in reg.load()['windows']:
        if w['target']=='node115' and (w['id']==identity or w['start']<A+N and w['end']>A):
            assert w==row, w['id']
    reg.upsert_windows([row],shard='research/byte-windows/fp-vaults.json',
                       evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


def check(args):
    a,b = args.dirs
    assert a.resolve()!=b.resolve()
    mem,src,q,body,slots = build(a)
    assert (mem,src,q,body,slots)==build(b)
    data = v.load_target()
    print(v.TARGET_SHA256,'two equal builds',v.sha(mem))
    fs = extents(data)
    assert fs[A]['end']==A+N
    target = read(data,A,N)
    assert masked(body,slots,target) and hits(data,fs,body,slots)==[A]
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    off = A-text['sh_addr']+text['sh_offset']
    dest = predict(data[:off]+bytes(N)+data[off+N:],fs)
    assert place(body,slots,A,dest)==target
    local = destinations(mem,q,slots)
    for k,n in [('scale',8),('assertion',85),('config',32),('table',40)]:
        assert read(mem,local[k],n)==read(data,dest[k],n)
    assert read(mem,local['scale'],8)==struct.pack('<d',100.)
    assert len(v.mask_of(slots))==100
    raw = sum(x==y for x,y in zip(body,target))
    frames = unwind(mem,src[q],data,fs[A])
    print(hex(A),hex(A+N),'object',raw,'outside 1549/1549, placed 1649/1649, CIE FDE LSDA equal')
    rel = refs(mem)
    helpers = {}
    for role,x in (DIRECT | INDIRECT).items():
        if role=='resume':
            continue
        y = rel[local[role]] if role in INDIRECT else local[role]
        m,n = src[y]['end']-y,fs[x]['end']-x
        left,right = read(mem,y,m),read(data,x,n)
        helpers[role]=dict(source=y,target=x,source_size=m,target_size=n,
                           source_sha256=v.sha(left),target_sha256=v.sha(right))
        print(role,hex(x),m,n)
    compare_helpers(a,mem,data,helpers)
    assert place(body,slots,A,dest|dict(grow=0x64e5f90))!=target
    for key,val in dest.items():
        assert place(body,slots,A,dest|{key:val+1})!=target
    assert not masked(body,slots,target[:-1]) and not masked(body,slots,read(data,A+1,N))
    for i in range(N):
        bad = bytearray(target)
        bad[i]^=1
        assert masked(body,slots,bad)==(i in v.mask_of(slots)) and bad!=target
    print('shift, truncation, binding and bit controls passed')
    doc = dict(target_sha256=v.TARGET_SHA256,source_frame=src[q],target_frame=fs[A],
               fields=slots,bindings=dest,source_bindings=local,unwind=frames,
               helpers=helpers,raw_before=raw,raw_after=N)
    files = {'object.bin':body,'placed.bin':place(body,slots,A,dest),
             'records.json':(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode()}
    for name,blob in files.items():
        if args.write:
            (HERE/name).write_bytes(blob)
        assert (HERE/name).read_bytes()==blob
    if args.register:
        register(files)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    parser=argparse.ArgumentParser()
    parser.add_argument('dirs',nargs=2,type=Path)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--register',action='store_true')
    check(parser.parse_args())
