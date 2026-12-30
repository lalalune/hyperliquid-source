"""RE-010 #3920. Resolve the smaller-address MainOrHip3 sequence visitor and boxed schema."""
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT/'research/work-items'
FIRST = ITEMS/'RE-010-dex-hip3-visitor'
WINDOW_PREFIX = 'node115-dex-hip3-low-'
A, BOX = 0x1865570, 0x2b86f90
# Observed base VA -> object RELA offsets. The +12 addends select table+16.
SITES = {
    0x641f2c0: [44, 275, 543],
    0x641ce90: [51, 282, 550],
    0x17fbb40: [58, 565],
    0x2bc2e40: [110],
    0x2b86f90: [345],
    0x2bc0d30: [430],
    0x189d9a0: [611],
    0x64df4a0: [627, 1519, 1554, 2127, 2191],
    0x2751350: [753],
    0x641f960: [912, 935, 1583, 1590],
    0x26494b0: [1102],
    0x2b643c0: [1340],
    0x189e660: [1431, 2155],
    0x641ce88: [1566],
    0x29af3c0: [1571],
    0x642e2b8: [1991, 2028, 2043, 2058],
    0x64df520: [1997, 2034, 2049, 2064, 2088],
    0x26a0430: [2016],
    0x64459b0: [2073],
    0x6445938: [2082],
    0x1881be0: [2170],
    0x63f0a50: [2199, 2220],
    0x18a50c0: [2212],
    0x64df4c0: [2226],
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i,r in enumerate(records):
        a = r['start']
        label = 'MainOrHip3 Hip3 sequence visitor' if a==A else 'Box<Hip3Schema> U8Deserializer'
        row = dict(id=WINDOW_PREFIX+format(a,'x'), component='dex-registry', target='node115',
                   label=f'{label} ({a:#x})', evidence=doc, start=a, end=r['end'],
                   target_body_sha256=r['target_body_sha256'],
                   source=dict(path=body, encoding='binary', offset=r['source_offset'], length=r['end']-a,
                               body_sha256=r['source_body_sha256']),
                   source_kind='first-party clean-room rebuild',
                   boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC',
                   relocations=dict(path=doc, pointer=['records',i,'relocations']))
        if a==BOX:
            row.update(dependency='vendored-crates',source_kind='Published serde_core instantiated by independent Rust')
        windows.append(row)
    return dict(evidence_sha256={body:bodies_sha,doc:census_sha},windows=windows)


def build(tmp,probe):
    prefix = '/home/ubuntu/hl/code_Mainnet/z_vendor/'
    flags = ['-C','save-temps','-C','symbol-mangling-version=v0','-C','llvm-args=-import-instr-limit=70',
             f'--remap-path-prefix={ROOT}/src/node-runtime/vendor/serde_core-1.0.229={prefix}serde_core',
             f'--remap-path-prefix={ROOT}/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2={prefix}hashbrown-0.15.2']
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(tmp),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','-j5',
                    '--config','profile.release.package.alt_state_decode.codegen-units=16'],
                   cwd=probe,env=env,check=True)


def collect(tmp):
    high = runpy.run_path(str(FIRST/'census.py'))
    fields = high['fields']
    sys.path.insert(0,str(ITEMS/'RE-010-dex-cap-tree'))
    from tree import (ELFFile,bp,read,digest,require,relas,literal,unwind,eh_frame_records)
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw)==high['SHA'],'node #115')
    print('node #115',high['SHA'])
    elf = ELFFile(io.BytesIO(raw))
    frames = {r['start']:r for r in eh_frame_records(raw)[1]}
    relative = {o:a for o,t,a in struct.iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()) if t==8}
    defs,funcs = {},{}
    for path in sorted((tmp/'release/deps').glob('alt_state_decode_bin-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym.name and isinstance(sym['st_shndx'],int):
                defs[sym.name] = (obj,sym)
                if sym['st_info']['type']=='STT_FUNC':
                    funcs[sym.name] = (obj,obj.get_section(sym['st_shndx']))

    def constant(o,item,sym):
        if item is not None:
            return o,item,0
        o,s = defs[sym]
        return o,o.get_section(s['st_shndx']),s['st_value']

    def target(a):
        return read(elf,a,frames[a]['end']-a,'.text')

    def select(n):
        name, = [s for s,(_,g) in funcs.items() if 'MainOrHip3' in s and g.data_size==n]
        return name

    def compare(a,name):
        obj,sec = funcs[name]
        sy = defs[name][1]
        src,tgt = sec.data(),target(a)
        require(sy['st_value']==0 and sy['st_size']==len(src)==len(tgt),('extent',hex(a)))
        rel = [r for r,_ in fields(obj,sec)]
        cmp = bp.compare(src,tgt,rel)
        require(cmp['relocation_qualified'],(hex(a),cmp['non_relocation_difference_offsets'][:8]))
        for j in range(len(rel)):
            require(not bp.compare(src,tgt,rel[:j]+rel[j+1:])['relocation_qualified'],'omitted field')
        eh = unwind(elf,frames[a],name,obj,sec)
        print(hex(a),len(src),'raw',cmp['raw_equal_bytes'],'outside',cmp['non_relocation_bytes'],
              'fields',len(rel),'CFI/LSDA pass')
        return dict(start=a,end=frames[a]['end'],frame=frames[a],symbol=name,relocations=rel,
                    source_body_sha256=digest(src),target_body_sha256=digest(tgt),comparison=cmp,unwind=eh)

    n = select(2230)
    require('SeqDeserializer' in n and 'visit_seq' in n and 'Copied' in n,'visitor type')
    parent = select(12322)
    p,s = funcs[parent]
    v = 0x1c31270
    entry, = [r for r,_ in fields(p,s) if r['symbol'].removeprefix('.text.')==n]
    caller = target(v)
    require(entry['offset']==5309 and entry['kind']==4 and entry['addend']==-4 and
            s.data()[5308]==caller[5308]==0xe8 and v+5313+struct.unpack_from('<i',caller,5309)[0]==A,'caller')
    mismatch = bp.compare(s.data(),caller,[r for r,_ in fields(p,s)])['non_relocation_difference_offsets']
    require(mismatch and len(target(high['A']))==2202,'other readers')
    print('parent',hex(v+5308),caller[5308:5313].hex(),'outside differences',len(mismatch))
    root = compare(A,n)
    obj,sec = funcs[n]
    sites = {i:v for v,offsets in SITES.items() for i in offsets}
    placed = bytearray(sec.data())
    data,callees = {},{}
    for f,item in fields(obj,sec):
        i,k,add,sym = (f[x] for x in ('offset','kind','addend','symbol'))
        require(f['symbol_offset']==0 and placed[i:i+4]==bytes(4),'RELA')
        if k==22:
            require(i==864 and add==-4 and 'RandomState' in sym and 'KEYS' in sym
                    and placed[861:864]==bytes.fromhex('488b1d'),'TLS source')
            tls_name = sym
            placed[861:864] = bytes.fromhex('48c7c3')
            struct.pack_into('<i',placed,i,high['TLS'])
            continue
        a = sites.pop(i)
        struct.pack_into('<i',placed,i,a+add-A-i)
        if k==4:
            require(placed[i-1]==0xe8 and add==-4,'PLT32')
            if a==0x63f0a50:
                require(sym=='_Unwind_Resume','PLT')
            else:
                name = sym.removeprefix('.text.')
                require(callees.setdefault(a,name)==name,'reuse')
        elif k==9:
            addr,token = high['GOT'][a]
            require(token in sym and relative[a]==addr,'GOT')
            data[hex(a)] = hex(addr)
        else:
            require(k==2 and add==(12 if i in (935,1583) else -4),'PC32')
            u,g,off = constant(obj,item,sym)
            require(off==0 and g.data()==read(elf,a,g.data_size,'.data.rel.ro'),'data')
            if a in (0x642e2b8,0x64459b0,0x6445938):
                data[hex(a)] = literal(u,g,elf,a,relative)
                continue
            (pos,kind,delta,key,sub), = relas(u,g)
            dest = relative[a+pos]
            require(kind==1,'absolute')
            if a in (0x641ce88,0x641ce90):
                require((pos,delta,dest) in ((0,0,0x1879450),(24,0,0x5c4f180)),'accessor or fmt')
                callees[dest] = key.removeprefix('.text.')
            else:
                text = {0x641f2c0:b'struct variant MainOrHip3::Hip3 with 6 elements',0x641f960:b'\xff'*16}[a]
                require(sub.data()[delta:delta+len(text)]==text==read(elf,dest,len(text),'.rodata'),'literal')
            data[hex(a)] = [g.data().hex(),pos,hex(dest)]
    require(not sites and placed==target(A) and len(callees)==15,'all sites')
    for i in (345,864):
        bad = high['flipped'](target(A),i)
        require(bp.compare(sec.data(),bad,root['relocations'])['relocation_qualified'] and bad!=placed,'placement')
    require(not bp.compare(sec.data(),high['flipped'](target(A),0),root['relocations'])['relocation_qualified'],'opcode')
    require('U8Deserializer' in callees[BOX] and 'Hip3Schema' in callees[BOX] and '3Box' in callees[BOX],'boxed')
    box = compare(BOX,callees.pop(BOX))
    u,g = funcs[box['symbol']]
    b = target(BOX)
    for off,k,add,key,item in relas(u,g):
        va = BOX+off+struct.unpack_from('<i',b,off)[0]-add
        require(va=={43:0x644bc58,65:0x64dfed0,87:0x2d49fb0,99:0x44f07a,109:0x18be120}[off],'box site')
        if off==43:
            require(item.data()==read(elf,va,32,'.data.rel.ro')==struct.pack('<4Q',0,0,1,0),'schema vtable')
            (pos,kind,delta,symbol,_), = relas(u,item)
            require((pos,kind,delta,relative[va+24])==(24,1,0,0x2c7d4b0) and 'Hip3Schema' in symbol,'Expected')
            callees[0x2c7d4b0] = symbol
            (_,_,_,_,text), = relas(*funcs[symbol])
            fmt = target(0x2c7d4b0)
            ptr = 0x2c7d4b0+18+struct.unpack_from('<i',fmt,14)[0]
            require(text.data()==b'struct Hip3Schema'==read(elf,ptr,17,'.rodata'),'schema text')
            data[hex(va)] = [hex(relative[va+24]),hex(ptr),text.data().decode()]
        elif off==99:
            _,t,x = constant(u,item,key)
            raw_fmt = t.data()[x:x+30]
            require(raw_fmt==read(elf,va,30,'.rodata') and b'invalid type' in raw_fmt,'format')
            data[hex(va)] = raw_fmt.hex()
        else:
            callees[relative[va] if k==9 else va] = key.removeprefix('.text.')
    helpers = {hex(a):compare(a,name) for a,name in sorted(callees.items())}
    access = helpers['0x1879450']['relocations']
    require([r['offset'] for r in access]==[3,43,51] and access[2]['symbol']==callees[0x26a0430],'accessor')
    for r in access[:2]:
        require(r['symbol']==tls_name and struct.unpack_from('<i',target(0x1879450),r['offset'])[0]==high['TLS'],'TLS')
    require(0x1879450+55+struct.unpack_from('<i',target(0x1879450),51)[0]==0x26a0430,'TLS init')
    root['source_offset'] = 0
    box['source_offset'] = len(sec.data())
    doc = dict(target_sha256=high['SHA'],records=[root,box],sites=SITES,helpers=helpers,data=data,
               caller=dict(frame=frames[v],edge=entry,site=caller[5308:5313].hex(),mismatches=len(mismatch)))
    return sec.data()+g.data(),json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n'


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        build(Path(tmp),runpy.run_path(str(FIRST/'census.py'))['HARNESS'])
        body,text = collect(Path(tmp))
    if sys.argv[1:]==['--write']:
        (HERE/'bodies.bin').write_bytes(body)
        (HERE/'census.json').write_text(text, encoding="utf-8")
    elif sys.argv[1:] or body!=(HERE/'bodies.bin').read_bytes() or text!=(HERE/'census.json').read_text(encoding="utf-8"):
        raise SystemExit('usage: census.py [--write], or stale packet')
