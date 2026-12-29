"""Compare alloc and std error propagation from the byte Vec reserve site."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from runpy import run_path
from struct import pack, unpack_from
from pathlib import Path
from subprocess import check_output
from elftools.elf.elffile import ELFFile
from hashlib import sha256

lib = Path(check_output(['rustc','--print','target-libdir']).decode().strip())
archive, = lib.glob('liballoc-*.rlib')
member, = [x for x in check_output(['ar','t',archive]).decode().splitlines() if x.endswith('.o')]
data = check_output(['ar','p',archive,member])
print(archive.name,sha256(archive.read_bytes()).hexdigest(),member,sha256(data).hexdigest())
src = ELFFile(BytesIO(data))
sec = list(src.iter_sections())
rels = {s['sh_info']:s for s in sec if s['sh_type']=='SHT_RELA'}
sym = src.get_section_by_name('.symtab')
eh = src.get_section_by_name('.eh_frame').data()
refs = list(src.get_section_by_name('.rela.eh_frame').iter_relocations())
def symbol(r):
    return sym.get_symbol(r['r_info_sym'])


prior = Path(__file__).resolve().parent.parent/'vec-retry'
with redirect_stdout(StringIO()) as log:
    v = run_path(str(prior/'compare.py'))
require, code, e, ctx, node, rel, digest, md = (
    v[k] for k in 'require code e ctx node rel digest md'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
require(digest(data)=='d231149d066fe4bba5905fd80bb8f48a5c1ff2a2eb0ea063c2e8346f9216c757')
print('RE-002 #11390 Linux x86-64 #115',digest(node),'vec-retry',digest(log.getvalue().encode()))
record, check, fde = (e[k] for k in ['record','check','fde'])
def frame(i,pc):
    r, = [r for r in refs if symbol(r)['st_shndx']==i]
    require(r['r_info_type']==2 and r['r_addend']==symbol(r)['st_value']==0)
    pos = r['r_offset']-8
    raw = record(eh,pos)
    require(raw[8:17]==pack('<IIB',0,len(code(pc)),0))
    cie = record(eh,pos+4-unpack_from('<I',raw,4)[0])
    f = fde[pc]
    a,b = f['fde'],f['cie']
    require(not f['lsda'] and record(node,b)==cie)
    print('FRAME',hex(pos),hex(a),hex(b),cie.hex())
    check('FDE',raw,raw[:4]+pack('<Ii',a+4-b,pc-a-8)+raw[12:],record(node,a))


# Resolve source location by its complete path, length, line and column.
r, = rels[258].iter_relocations()
require((r['r_info_type'],r['r_offset'],symbol(r)['st_shndx'])==(1,0,230))
location = sec[258].data()
n,line,col = unpack_from('<QII',location,8)
path = sec[230].data()[r['r_addend']:r['r_addend']+n]
require(path.endswith(b'/library/alloc/src/raw_vec/mod.rs') and (n,line,col)==(80,28,5))
base = e['area']['sh_addr']
area = e['area'].data()
hits = [(a,p) for a,t,p in e['rows'] if t==8 and base<=a<base+len(area)
        and area[a-base:a-base+24]==location and node[p:p+n]==path]
print('LOCATIONS',[(hex(a),hex(p)) for a,p in hits],location.hex(),path,line,col)
require(hits==[(0x63f3cf0,0x44a7ae)] and rel(0x63f3cf0)==0x44a7ae)
check('LOCATION',location,location,area[0x63f3cf0-base:0x63f3cf0-base+24])
check('PATH',path,path,node[0x44a7ae:0x44a7ae+n])
msg = sec[257].data()
check('MESSAGE',msg,msg,node[0x456d73:0x456d73+len(msg)])
require(len(msg)*2+1==code(0x141e280)[19]==35)
require(sec[121].data()==sec[108].data() and sec[271].data()!=msg and sec[272].data()!=location)
print('REJECT identical code different data',sec[271].data(),sec[272].data().hex())
require(rel(0x64df498)==0x141e264)
alloc = {106:(0x141e264,[0x64df6b0,0x64df490]),104:(0x141e251,[0x64df6a8]),
         108:(0x141e280,[0x456d73,0x63f3cf0,0x64df6b8])}
for i,(pc,addresses) in alloc.items():
    raw = sec[i].data()
    pred = bytearray(raw)
    print('ALLOC',i,sec[i].name,hex(pc),hex(fde[pc]['end']))
    for r,a in zip(rels[i].iter_relocations(),addresses,strict=True):
        j,k = symbol(r)['st_shndx'],r['r_offset']
        require(r['r_addend']==-4 and raw[k:k+4]==bytes(4))
        if j in [257,258]:
            require(r['r_info_type']==2 and a=={257:0x456d73,258:0x63f3cf0}[j])
        else:
            require(r['r_info_type']==9)
            dest = rel(a)
            if j in alloc:
                require(dest==alloc[j][0])
            elif dest==0x1680e80:
                require(symbol(r).name==v['std']['linked'](dest,'sysroot-call'))
            else:
                require(dest==0x5c827a0 and ctx['sections'][589].name.endswith(symbol(r).name))
        pred[k:k+4] = pack('<i',a-pc-k-4)
        print('FIELD',k,r['r_info_type'],j,symbol(r).name,hex(a))
    check('TEXT',raw,pred,code(pc))
    frame(i,pc)

bindings = {1317:(9,0x64ec700),327:(9,0x64ec5d0),481:(4,0x5c81140),
            3246:(9,0x64ec698),1312:(9,0x64ec6a0),1329:(9,0x64e02e8)}
for i,pc in [(1317,0x5c9af00),(327,0x5c78370),(3246,0x64fffb8),
             (1312,0x5c9ad9a),(1329,0x5c9b050)]:
    require(rel(bindings[i][1])==pc)
    print('ENDPOINT',i,ctx['sections'][i].name,hex(pc))
bss = e['elf'].get_section_by_name('.bss')
require(bss['sh_addr']<=0x64fffb8<=bss['sh_addr']+bss['sh_size']-8)
require(ctx['sections'][3246]['sh_size']==8 and ctx['sections'][3246]['sh_type']=='SHT_NOBITS')
for i,pc in [(589,0x5c827a0),(1317,0x5c9af00),(327,0x5c78370),(481,0x5c81140)]:
    ctx['place'](pc,i,bindings)
    for x in md.disasm(code(pc),pc):
        print(hex(x.address),x.bytes.hex(),f'{x.mnemonic} {x.op_str}'.rstrip())
require(sec[104].data()==ctx['sections'][589].data() and code(0x141e251)!=code(0x5c827a0))
require(code(0x141e251)[4:13]==bytes.fromhex('4889f84889f74889c6'))
print('PASS two register swaps, distinct destinations, shared unplaced code')

# Distinguish the second 9-byte call stub from the backtrace wrapper.
require(ctx['sections'][1329].data()==ctx['sections'][327].data())
ctx['place'](0x5c9b050,1329,{1505:(4,0x5c9fd70)})
require(code(0x5c9b050)!=code(0x5c78370))
print('ABORT CALLEE',ctx['sections'][1505].name,hex(fde[0x5c9fd70]['end']))
setter = ctx['sections'][1310].data()
hits = []
for pc,f in fde.items():
    if f['end']==pc+len(setter) and code(pc)==setter[:3]+pack('<i',0x64ec698-pc-7)+setter[7:]:
        hits.append(hex(pc))
print('SETTER same slot and full code',hits)

# Layout boundary for the Vec<u8> caller. No allocation is attempted.
ops = {x.address:x for a in [v['reserve'],v['grow']] for x in md.disasm(code(a),a)}
for pc in (0x5c7f85b,0x5c7f85e,0x5c7f8bc,0x5c7f8c4,0x5c7f8c8,
           0x5c8ba10,0x5c8ba1a,0x5c8ba1d,0x5c8ba20,0x5c8ba32,
           0x5c8ba94,0x5c8baae,0x5c8bab2):
    x = ops[pc]
    print('EDGE',hex(pc),x.bytes.hex(),x.mnemonic,x.op_str)
limit = (ops[0x5c8ba10].operands[1].imm % (1<<64))-1
require(limit==2**63-1 and ops[0x5c8ba20].mnemonic=='seta')
require(ops[0x5c7f85e].operands[0].imm==0x5c7f8bc)
for cap,used,n in [(0,0,1),(0,0,limit),(1,1,limit),(limit//2,limit//2,1),
                   (limit//2+1,limit//2+1,1),(limit,limit,1)]:
    need = used+n
    require(need<1<<64 and need>cap)
    size = max(need,cap*2,8)
    print('BOUND',cap,used,n,size,'overflow' if size>limit else 'allocator')
require(0x64ec518 in ctx['slots']['abort'])
ctx['place'](0x5c9fd70,1505,{'abort':(9,0x64ec518)})
print('IMPORT abort',hex(0x64ec518))

# Candidate metadata for the controller. Verify source PC32 and the CIE too.
for i,pc in [(327,0x5c78370),(1329,0x5c9b050),(1505,0x5c9fd70)]:
    off,r = next((k-8,r) for k,r in ctx['refs'].items() if ctx['symbol'](r)['st_shndx']==i)
    require(r['r_info_type']==2 and r['r_addend']==ctx['symbol'](r)['st_value']==0)
    f = fde[pc]
    a,b = f['fde'],f['cie']
    raw = record(ctx['buf'],off)
    cie = record(ctx['buf'],off+4-unpack_from('<I',raw,4)[0])
    require(record(node,b)==cie and len(raw)==28 and not f['lsda'])
    pred = raw[:4]+pack('<Ii',a+4-b,pc-a-8)+raw[12:]
    print('CANDIDATE .eh_frame section',i,'source offset',hex(off),'target',hex(a),
          'cie',hex(b),cie.hex(),'raw sha256',digest(raw))
    check('FRAME_BYTES',raw,pred,record(node,a))
