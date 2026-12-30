"""RE-010 #3920. Hip3 sequence visitor, its actual caller and TLS accessor."""
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / 'research/work-items'
HARNESS = ITEMS / 'RE-007-node115-dex-registry-identity-batch-10/harness'
WINDOW_PREFIX = 'node115-dex-hip3-visitor-'
A = 0x48398b0
PARENT = 0x4ae7bd0
ACCESS = 0x484e0a0
TLS = -0x450
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLS = {0x47d2d20, 0x549dea0, 0x4e17580, 0x549bd80, 0x4871bf0, 0x5360ec0,
         0x589c860, 0x4ee4230, 0x48727c0, 0x4f0a070, 0x4e39080, 0x4856690, 0x4879100}
# Addresses at the observed RELA sites, independent of the replay buffer.
SITES = {
    0x6499cc8:(41,482,1941), 0x64978f8:(48,489,1948), 0x47d2d20:(55,504),
    0x549dea0:(132,), 0x4e17580:(223,), 0x549bd80:(316,), 0x4871bf0:(545,),
    0x64df4a0:(561,1486,1521,2101,2165), 0x5360ec0:(695,), 0x649a358:(852,875,1550,1557),
    0x589c860:(1039,), 0x4ee4230:(1315,), 0x48727c0:(1406,2134), 0x64978f0:(1533,),
    0x4f0a070:(1538,), 0x4e39080:(1977,), 0x649cef8:(1989,2002,2017,2032),
    0x64df520:(1995,2008,2023,2038,2062), 0x649e8b8:(2047,), 0x649ea60:(2056,),
    0x4856690:(2144,), 0x63f0a50:(2173,2192), 0x4879100:(2184,), 0x64df4c0:(2198,),
}
GOT = {0x64df4a0:(0x635de30,'_rjem_sdallocx'), 0x64df520:(0x1681da0,'panic_const_add_overflow'),
       0x64df4c0:(0x1680cab,'panic_in_cleanup')}


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    row = dict(id=WINDOW_PREFIX+format(A,'x'), component='dex-registry', target='node115',
               label='MainOrHip3 Hip3 visit_seq over copied bytes', evidence=doc,
               start=rec['start'], end=rec['end'], target_body_sha256=rec['target_body_sha256'],
               source=dict(path=body, encoding='binary', offset=rec['source_offset'],
                           length=rec['end']-rec['start'], body_sha256=rec['source_body_sha256']),
               source_kind='first-party clean-room rebuild',
               boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO Hip3 visit_seq STT_FUNC',
               relocations=dict(path=doc, pointer=['records',0,'relocations']))
    return dict(evidence_sha256={body:bodies_sha, doc:census_sha}, windows=[row])


def compile_probe(dest):
    prefix = '/home/ubuntu/hl/code_Mainnet/z_vendor/'
    flags = ['-C','save-temps','-C','symbol-mangling-version=v0','-C','llvm-args=-import-instr-limit=70',
             f'--remap-path-prefix={ROOT}/src/node-runtime/vendor/serde_core-1.0.229={prefix}serde_core',
             f'--remap-path-prefix={ROOT}/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2={prefix}hashbrown-0.15.2']
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=str(dest),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','-j5'],
                   cwd=HARNESS, env=env, check=True)


def fields(obj, section):
    table = obj.get_section_by_name('.rela'+section.name)
    if table is None:
        return
    symbols = obj.get_section(table['sh_link'])
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        i = sym['st_shndx']
        dest = obj.get_section(i) if isinstance(i,int) else None
        row = dict(offset=r['r_offset'], kind=r['r_info_type'], width=4, addend=r['r_addend'],
                   symbol=sym.name or dest.name, symbol_offset=sym['st_value'])
        if row['kind'] == 22:
            row['relaxation'] = 'gottpoff-ie-le'
        yield row, dest


def flipped(b, i):
    return b[:i]+bytes([b[i]^1])+b[i+1:]


def collect(dest):
    sys.path.insert(0,str(ITEMS/'RE-010-dex-cap-tree'))
    from tree import ELFFile, bp, digest, eh_frame_records, literal, read, relas, require, unwind
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw)==SHA, 'node #115')
    elf = ELFFile(io.BytesIO(raw))
    frames = {r['start']:r for r in eh_frame_records(raw)[1]}
    relative = {o:a for o,t,a in struct.iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()) if t==8}
    tls, = [s for s in elf.iter_segments() if s['p_type']=='PT_TLS']
    tbss = elf.get_section_by_name('.tbss')
    require(tls['p_memsz'] % tls['p_align']==0 and tls['p_vaddr'] % tls['p_align']==0, 'TLS layout')
    slot = tls['p_vaddr']+tls['p_memsz']+TLS
    require(tbss['sh_addr'] <= slot == 0x63f38d0 and slot+17 <= tbss['sh_addr']+tbss['sh_size'], 'tbss')
    plt = read(elf,0x63f0a50,6,'.plt')
    jump, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
             if r['r_offset']==0x64ee178 and r['r_info_type']==7]
    require(plt[:2]==b'\xff\x25' and 0x63f0a56+int.from_bytes(plt[2:],'little',signed=True)==jump['r_offset']
            and elf.get_section_by_name('.dynsym').get_symbol(jump['r_info_sym']).name=='_Unwind_Resume','PLT')
    definitions = {}
    funcs = {}
    for path in sorted((dest/'release/deps').glob('alt_state_decode_bin-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym.name and isinstance(sym['st_shndx'],int):
                definitions[sym.name] = (obj,sym)
                if sym['st_info']['type']=='STT_FUNC':
                    funcs[sym.name] = (obj,obj.get_section(sym['st_shndx']))

    def target(a):
        return read(elf,a,frames[a]['end']-a,'.text')

    def select(size):
        name, = [n for n,(_,s) in funcs.items() if 'MainOrHip3' in n and s.data_size==size]
        return name

    root = select(2202)
    require(all(token in root for token in ('visit_seq','SeqDeserializer','Copied','rmp_serde')), 'visitor')
    parent = select(12322)
    obj,sec = funcs[parent]
    caller = target(PARENT)
    edge, = [r for r,_ in fields(obj,sec) if r['symbol'].removeprefix('.text.')==root]
    off = edge['offset']
    require(off==5309 and edge['kind']==4 and edge['addend']==-4 and
            sec.data()[off-1]==caller[off-1]==0xe8 and PARENT+off-1==0x4ae908c, 'parent call')
    def reaches_root(buf):
        return PARENT+off+4+struct.unpack_from('<i',buf,off)[0]==A
    require(reaches_root(caller) and not reaches_root(flipped(caller,off)), 'parent destination')
    parent_cmp = bp.compare(sec.data(),caller,[r for r,_ in fields(obj,sec)])
    require(not parent_cmp['relocation_qualified'] and len(target(0x1865570))==2230, 'negative bodies')
    print('parent',hex(PARENT),len(caller),'unmasked differences',len(parent_cmp['non_relocation_difference_offsets']),
          'call',hex(PARENT+off-1),caller[off-1:off+4].hex(),hex(A))

    def comparison(a,name):
        o,s = funcs[name]
        b,t = s.data(),target(a)
        u,sy = definitions[name]
        require(u is o and sy['st_value']==0 and sy['st_size']==len(b)==len(t), ('extent',hex(a)))
        rows = [r for r,_ in fields(o,s)]
        cmp = bp.compare(b,t,rows)
        require(cmp['relocation_qualified']==(a!=0x4e17580), ('edge',hex(a),cmp))
        frame = frames[a]
        eh = unwind(elf,frame,name,o,s)
        print(hex(a),len(b),'raw',cmp['raw_equal_bytes'],'outside',cmp['equal_non_relocation_bytes'],
              '/',cmp['non_relocation_bytes'],'fields',len(rows),'CFI+LSDA pass')
        return dict(start=a,end=frame['end'],symbol=name,source_body_sha256=digest(b),
                    target_body_sha256=digest(t),relocations=rows,comparison=cmp,
                    frame=frame,unwind=eh)

    rec = comparison(A,root)
    rec['source_offset'] = 0
    obj,sec = funcs[root]
    src,tgt = sec.data(),target(A)
    calls,constants,indirect,got = {},{},{},{}
    sites = {i:a for a,indices in SITES.items() for i in indices}
    placed = bytearray(src)
    for r,item in fields(obj,sec):
        i,k,add,sym = (r[x] for x in ('offset','kind','addend','symbol'))
        require(r['symbol_offset']==0 and src[i:i+4]==bytes(4),'root RELA')
        if k==22:
            require((i,add)==(806,-4) and 'RandomState' in sym and 'KEYS' in sym and
                    src[i-3:i]==bytes.fromhex('4c8b2d'), 'IE symbol')
            tls_name = sym
            placed[i-3:i] = bytes.fromhex('49c7c5')
            struct.pack_into('<i',placed,i,TLS)
            continue
        base = sites.pop(i)
        struct.pack_into('<i',placed,i,base+add-A-i)
        if k==4:
            name = sym.removeprefix('.text.')
            require(add==-4 and src[i-1]==0xe8,'PLT32 call')
            if name=='_Unwind_Resume':
                require(base==0x63f0a50,'unwind')
            else:
                require(calls.setdefault(base,name)==name,'call reuse')
        elif k==9:
            addr,token = GOT[base]
            require(token in sym and relative[base]==addr and add==-4,'GOT')
            got[base] = addr
        else:
            require(k==2 and (add==-4 or (base==0x649a358 and add==12)),'PC32')
            u = obj
            if item is None:
                u,sy = definitions[sym]
                require(sy['st_value']==0,'external constant offset')
                item = u.get_section(sy['st_shndx'])
            buf = item.data()
            require(buf==read(elf,base,len(buf),'.data.rel.ro'),'constant')
            if base in (0x649cef8,0x649e8b8,0x649ea60):
                constants[base] = literal(u,item,elf,base,relative)
                continue
            (offset,kind,delta,key,sub), = relas(u,item)
            va = relative[base+offset]
            require(kind==1,'absolute link')
            if base in (0x64978f0,0x64978f8):
                require((offset,delta,va,len(buf)) in [(0,0,ACCESS,8),(24,0,0x5c4f180,32)],'fn slot')
                indirect[va] = key.removeprefix('.text.')
            else:
                expected = {0x6499cc8:b'struct variant MainOrHip3::Hip3 with 6 elements',0x649a358:b'\xff'*16}[base]
                require(offset==0 and sub.data()[delta:delta+len(expected)]==expected==
                        read(elf,va,len(expected),'.rodata'),'payload')
            constants[base] = [buf.hex(),offset,hex(va)]
    require(not sites and placed==tgt and len(constants)==7 and set(calls)==CALLS and set(got)==set(GOT)
            and set(indirect)=={ACCESS,0x5c4f180}, 'placement')
    require('Expected3fmt' in indirect[0x5c4f180] and 'RandomState' in indirect[ACCESS], 'slots')
    helpers = [comparison(a,n) for a,n in sorted({**calls,**indirect}.items())]
    check = next(h for h in helpers if h['start']==ACCESS)
    for r in check['relocations']:
        i = r['offset']
        if r['kind']==22:
            require(r['symbol']==tls_name and struct.unpack_from('<i',target(ACCESS),i)[0]==TLS,'shared TLS')
        else:
            require(r['kind']==4 and r['symbol']==calls[0x4e39080] and
                    ACCESS+i+4+struct.unpack_from('<i',target(ACCESS),i)[0]==0x4e39080, 'init')
    require([r['offset'] for r in check['relocations']]==[3,43,51], 'accessor')
    rows = rec['relocations']
    for row in rows:
        require(not bp.compare(src,tgt,[r for r in rows if r!=row])['relocation_qualified'],'omit')
    require(not bp.compare(src,flipped(tgt,0),rows)['relocation_qualified'],'opcode')
    try:
        bp.compare(src,flipped(tgt,805),rows)
    except ValueError as e:
        require('Relaxation bytes' in str(e),str(e))
    else:
        raise ValueError('accepted wrong TLS register')
    redirected = flipped(tgt,223)
    require(bp.compare(src,redirected,rows)['relocation_qualified'] and placed!=redirected, 'masked call')
    wrong = flipped(tgt,806)
    require(bp.compare(src,wrong,rows)['relocation_qualified'] and placed!=wrong, 'masked TLS control')
    for addr,data in sorted(constants.items()):
        print(hex(addr),*data)
    print('TLS',src[803:810].hex(),tgt[803:810].hex(),TLS,hex(slot),'also',hex(ACCESS),'+3,+43')
    print('controls: caller redirect, omitted fields, opcode, TLS register and immediate, unequal sibling pass')
    doc = dict(target_sha256=SHA,sites=SITES,records=[rec],helpers=helpers,constants=constants,got=got,
               caller=dict(start=PARENT,end=frames[PARENT]['end'],symbol=parent,edge=edge,
                           raw=caller[off-1:off+4].hex(),differences=len(parent_cmp['non_relocation_difference_offsets'])))
    return src,json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n'


if __name__=='__main__':
    version = subprocess.check_output(['rustc','+1.95.0','-vV'],text=True)
    if 'host: x86_64-unknown-linux-gnu' not in version or 'release: 1.95.0\n' not in version:
        raise SystemExit(version)
    print(version.strip(),SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        compile_probe(Path(tmp))
        body,doc = collect(Path(tmp))
    if sys.argv[1:]==['--write']:
        (HERE/'bodies.bin').write_bytes(body)
        (HERE/'census.json').write_text(doc, encoding="utf-8")
    elif sys.argv[1:] or body!=(HERE/'bodies.bin').read_bytes() or doc!=(HERE/'census.json').read_text(encoding="utf-8"):
        raise SystemExit('usage: census.py [--write], or stale packet')
