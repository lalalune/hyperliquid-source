"""RE-010 #3920. MainOrHip3 JSON dispatcher and Hip3 variant, node #115."""
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
HARNESS = ITEMS/'RE-007-node115-dex-registry-identity-batch-12/harness'
HIGH = runpy.run_path(str(ITEMS/'RE-010-dex-hip3-visitor/census.py'))
WINDOW_PREFIX = 'node115-dex-hip3-json-'
A, PARENT = 0x3fac2d0, 0x449f8d0
# Independently recorded target bases (GOT slots for kind 9) by field offset.
SITES = {
    0x3ef1a90: [125, 2811, 5286, 5337, 5393, 5449, 5510, 5543, 6143, 7495, 7559, 7612, 7668, 7729, 7762],
    0x7bf7a4: [296],
    0x3f479f0: [339],
    0x64e08f8: [424],
    0x4501d0: [872],
    0x453090: [885],
    0x3ef1b00: [1020],
    0x4060ee0: [1159, 2462],
    0x401ddd0: [1275, 3850],
    0x3ffbbf0: [1414, 2873],
    0x64df508: [1472, 2641, 2679, 3157, 3202, 3508, 3546, 3702, 3790],
    0x64df480: [1486, 3168],
    0x3fc3fa0: [1567, 6246],
    0x3f251b0: [1683, 3370],
    0x40a08a0: [2028, 5114],
    0x3f23e00: [2134, 3413],
    0x451ccd0: [2260, 5877],
    0x3f4cb30: [2420, 2540, 3220, 3960, 5724, 6012],
    0x3ef3560: [2649],
    0x3f38b20: [2755, 3714],
    0x7c4913: [3026, 7153],
    0x46dd7f0: [3061, 3297, 4058, 6883, 6984, 7090, 7196, 7302, 7408],
    0x4325c4: [3076, 3315, 4085],
    0x46f32c0: [3089, 3328, 4098, 6914, 7015, 7121, 7227, 7333, 7439],
    0x3f40480: [3125, 8518, 8567, 8930],
    0x7c4907: [3254, 7047],
    0x3f38f10: [3400, 6087, 8097, 8212, 8866],
    0x3f38460: [3439, 4343],
    0x64df4a0: [3455, 3632, 3730, 4359, 5834, 8140, 8548, 8597],
    0x3ef34a0: [3516],
    0x3f385a0: [3652],
    0x647d620: [4002, 4289, 5060],
    0x647b348: [4009, 4296, 5067],
    0x7c490d: [4023, 7365],
    0x647b330: [4185, 4552, 6396],
    0x3f13310: [4190, 4557, 6401],
    0x647dd38: [4233, 4248, 4564, 4579, 5646, 5662, 6413],
    0x45a8f80: [4306, 5077],
    -0x450: [5575, 7834],
    0x3ed7fa0: [5799],
    0x6481d60: [6337],
    0x3ef2ab0: [6353],
    0x4671240: [6367],
    0x64df490: [6808, 7803],
    0x7c4918: [6840],
    0x43351a: [6901, 7002, 7108, 7214, 7320, 7426],
    0x7c4936: [6941],
    0x7c235e: [7259],
    0x647dd08: [7815, 7963, 8001, 8053],
    0x64df520: [7821, 7892, 7910, 7969, 8012, 8059],
    0x64e1c98: [7827],
    0x647f5e8: [7860, 7886],
    0x64df848: [7866, 7879],
    0x647f5d0: [7873, 7904],
    0x3f23b50: [8171, 8225, 8907],
    0x63f0a50: [8556, 8605, 8962],
    0x64df4c0: [8578, 8728, 8769, 8938, 8968],
    0x3f45a30: [8632, 8653, 8696, 8717],
    0x3d09760: [8749, 8954],
    0x3f1c440: [8834],
}
DISPATCH = {
    0x3ef1a90:[108], 0x3fb88f0:[132], 0x3f7f680:[256], 0x648a368:[307],
    0x3f8b430:[325], 0x648a3a8:[369], A:[387], 0x64df508:[447,585],
    0x3ef3450:[526,687], 0x44e0e10:[543,761,804], 0x647dd68:[617], 0x647b348:[624],
    0x64e0900:[635], 0x648c940:[699,740], 0x64df520:[705,731,746],
    0x648de00:[712,725], 0x64df848:[718], 0x44e1540:[789], 0x63f0a50:[812], 0x64df4c0:[818],
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i,r in enumerate(records):
        a = r['start']
        row = dict(id=WINDOW_PREFIX+format(a,'x'), component='dex-registry', target='node115',
                   label='MainOrHip3 JSON '+('dispatcher' if a==PARENT else 'Hip3 struct variant'),
                   evidence=doc, start=a, end=r['end'], target_body_sha256=r['target_body_sha256'],
                   source=dict(path=body, encoding='binary', offset=r['source_offset'], length=r['end']-a,
                               body_sha256=r['source_body_sha256']),
                   source_kind='first-party clean-room rebuild',
                   boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO MainOrHip3 JSON STT_FUNC',
                   relocations=dict(path=doc, pointer=['records',i,'relocations']))
        windows.append(row)
    return dict(evidence_sha256={body:bodies_sha,doc:census_sha},windows=windows)


def build(tmp):
    vendor = ROOT/'src/global-constants/vendor/serde_json-1.0.152'
    probe = tmp/'harness'
    shutil.copytree(HARNESS,probe)
    for path in ('Cargo.lock','Cargo.toml','l/Cargo.toml'):
        f = probe/path
        f.write_text(f.read_text(encoding="utf-8").replace('node-runtime/vendor/serde_json','global-constants/vendor/serde_json')
                     .replace('1.0.154','1.0.152'), encoding="utf-8")
    flags = [f'--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json',
             '-C','save-temps','-C','symbol-mangling-version=v0','-C','llvm-args=-import-instr-limit=70']
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(tmp),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo','+1.95.0','rustc','-p','alt_state_decode_bin','--config',
                    'profile.release.package.alt_state_decode.debug="line-tables-only"',
                    '--release','--offline','--locked','-j5','--','-C',
                    'llvm-args=-cgscc-inline-replay='+str(HERE/'inline.txt')],
                   cwd=probe,env=env,check=True)


def collect(tmp):
    fields = HIGH['fields']
    sys.path.insert(0,str(ITEMS/'RE-010-dex-cap-tree'))
    from tree import ELFFile,bp,read,digest,require,unwind,eh_frame_records
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw)==HIGH['SHA'],'node #115')
    print('node #115',HIGH['SHA'])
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

    def target(a):
        return read(elf,a,frames[a]['end']-a,'.text')

    def select(size):
        name, = [n for n,(_,s) in funcs.items() if 'MainOrHip3' in n and 'StrRead' in n and s.data_size==size]
        return name

    def code_name(name):
        return name.removeprefix('.text.unlikely.').removeprefix('.text.')

    def compare(a,name,root=False):
        obj,sec = funcs[name]
        src,tgt = sec.data(),target(a)
        sy = defs[name][1]
        require(sy['st_value']==0 and sy['st_size']==len(src)==len(tgt),('extent',hex(a)))
        rel = [r for r,_ in fields(obj,sec)]
        cmp = bp.compare(src,tgt,rel)
        require(cmp['relocation_qualified'],(hex(a),cmp['non_relocation_difference_offsets'][:8]))
        if root:
            for j in range(len(rel)):
                require(not bp.compare(src,tgt,rel[:j]+rel[j+1:])['relocation_qualified'],'omitted field')
            require(not bp.compare(src,HIGH['flipped'](tgt,0),rel)['relocation_qualified'],'entry')
        eh = unwind(elf,frames[a],name,obj,sec)
        print(hex(a),len(src),'raw',cmp['raw_equal_bytes'],'outside',cmp['non_relocation_bytes'],
              'fields',len(rel),'CFI/LSDA pass')
        return dict(start=a,end=frames[a]['end'],frame=frames[a],symbol=name,relocations=rel,
                    source_body_sha256=digest(src),target_body_sha256=digest(tgt),comparison=cmp,unwind=eh)

    got = {0x64df480:0x6355830,0x64df490:0x141e251,0x64df4a0:0x635de30,0x64df4c0:0x1680cab,
           0x64df520:0x1681da0,0x64df848:0x1681e40,0x64e08f8:0x5c56b60,0x64e0900:0x5c54bd0,
           0x64e1c98:0x5c9fd80}
    require(all(relative[k]==v for k,v in got.items()),'GOT')
    for section,slot,kind,token in [('.rela.dyn',0x64df508,6,'memcpy'),('.rela.plt',0x64ee178,7,'_Unwind_Resume')]:
        entry, = [r for r in elf.get_section_by_name(section).iter_relocations() if r['r_offset']==slot]
        require(entry['r_info_type']==kind and entry['r_addend']==0 and
                elf.get_section_by_name('.dynsym').get_symbol(entry['r_info_sym']).name==token,token)
    plt = read(elf,0x63f0a50,6,'.plt')
    require(plt[:2]==b'\xff\x25' and 0x63f0a56+struct.unpack_from('<i',plt,2)[0]==0x64ee178,'resume')
    methods = {0x647b348:(24,0x5c4f180),0x6481d60:(24,0x44dcc30),0x647b330:(0,0x3f1a8a0)}
    calls,constants = {},{}

    def bind(a,name):
        key = code_name(name)
        require(calls.setdefault(a,key)==key,('symbol reuse',hex(a)))

    def constant(obj,item,row,d):
        if d==0x46dd7f0:
            bind(d,row['symbol'])
            return
        if d in constants:
            require(constants[d]['symbol']==row['symbol'],('repeated data',hex(d)))
            return
        key = row['symbol']
        start = row['symbol_offset']
        if item is None:
            obj,sym = defs[key]
            item = obj.get_section(sym['st_shndx'])
            start = sym['st_value']
            size = sym['st_size']
        else:
            size = 16 if d in (0x4501d0,0x453090) else item.data_size
        data = item.data()[start:start+size]
        require(len(data)==size>0,('size',hex(d)))
        links = list(fields(obj,item))
        record = constants[d] = dict(symbol=key,bytes=data.hex(),references=[])
        if d==0x7bf7a4:
            require(data==bytes(116) and len(links)==29,'jump table')
            for j,(r,sec) in enumerate(links):
                i = 4*j
                dest = A+r['addend']-i
                require(r['kind']==2 and r['offset']==i and sec.name==funcs[select(8972)][1].name
                        and A<=dest<frames[A]['end'] and
                        d+struct.unpack('<i',read(elf,d+i,4,'.rodata'))[0]==dest,'switch')
                record['references'].append(hex(dest))
        elif d<0x1000000:
            require(data==read(elf,d,size,'.rodata'),('literal',hex(d),size))
        else:
            require(data==read(elf,d,size,'.data.rel.ro'),('descriptor',hex(d),data.hex()))
            require(len(links)=={0x648a368:4,0x648a3a8:6}.get(d,1),'pointer count')
            for r,sec in links:
                i = r['offset']
                dest = relative[d+i]
                require(r['kind']==1,'absolute')
                if d in methods:
                    require((i,dest)==methods[d] and r['addend']==0,'method')
                    bind(dest,r['symbol'])
                    record['references'].append(hex(dest))
                else:
                    pos = r['symbol_offset']+r['addend']
                    if sec is None:
                        owner,sym = defs[r['symbol']]
                        sec = owner.get_section(sym['st_shndx'])
                        pos += sym['st_value']
                    length = 16 if d==0x647dd38 else struct.unpack_from('<Q',data,i+8)[0]
                    text = sec.data()[pos:pos+length]
                    require(length>0 and len(text)==length and text==read(elf,dest,length,'.rodata'),
                            ('referent',hex(d),hex(dest),length))
                    record['references'].append([hex(dest),text.hex()])

    records,body = [],b''
    for a,size,table in [(A,8972,SITES),(PARENT,822,DISPATCH)]:
        n = select(size)
        require('struct_variant' in n if a==A else 'Deserialize' in n,'role')
        obj,sec = funcs[n]
        rec = compare(a,n,True)
        rec['source_offset'] = len(body)
        records.append(rec)
        body += sec.data()
        placed = bytearray(sec.data())
        sites = {i:v for v,offsets in table.items() for i in offsets}
        for r,t in fields(obj,sec):
            i,k,sym = r['offset'],r['kind'],r['symbol']
            d = sites.pop(i)
            require(placed[i:i+4]==bytes(4) and r['addend']==(12 if i in (4248,4564,5662) else -4),'RELA')
            if k==22:
                require(d==-1104 and i in (5575,7834) and 'RandomState' in sym and 'KEYS' in sym
                        and placed[i-3:i]==bytes.fromhex('488b35'),'TLS')
                placed[i-3:i] = bytes.fromhex('48c7c6')
                struct.pack_into('<i',placed,i,d)
                continue
            struct.pack_into('<i',placed,i,d+r['addend']-a-i)
            if k==2:
                constant(obj,t,r,d)
            elif k==4:
                require(placed[i-1]==0xe8,'PLT32')
                if d==0x63f0a50:
                    require(sym=='_Unwind_Resume','resume')
                else:
                    bind(d,sym)
            else:
                require(k==9,'GOTPCREL')
                if sym=='memcpy':
                    require(d==0x64df508,'memcpy')
                else:
                    bind(got[d],sym)
        require(not sites and placed==target(a),'placement')
        for i in ([1414,5575,7834] if a==A else [369,387]):
            bad = HIGH['flipped'](target(a),i)
            require(bp.compare(sec.data(),bad,rec['relocations'])['relocation_qualified'] and bad!=placed,'mutation')
    require(calls.pop(A)==select(8972) and calls[0x3f8b430]==select(6946),'variant edges')
    helpers,gaps = {},{}
    for d,key in sorted(calls.items()):
        if key not in funcs:
            print('external',hex(d),key)
            gaps[hex(d)] = [key,None]
            continue
        o,s = funcs[key]
        if s.data_size!=len(target(d)):
            print('extent',hex(d),s.data_size,len(target(d)))
            gaps[hex(d)] = [key,s.data_size]
            continue
        helpers[hex(d)] = compare(d,key)
    tls = [r for r in records[0]['relocations'] if r['kind']==22]
    accessor = helpers['0x3f1a8a0']['relocations']
    require(len(helpers)==40 and len(constants)==24 and len(gaps)==8,'edge counts')
    require([r['offset'] for r in accessor]==[3,43,51] and len(tls)==2,'KEYS accessor')
    for r in accessor[:2]:
        require(r['symbol']==tls[0]['symbol']==tls[1]['symbol'] and
                struct.unpack_from('<i',target(0x3f1a8a0),r['offset'])[0]==-1104,'TLS offset')
    require(0x3f1a8a0+55+struct.unpack_from('<i',target(0x3f1a8a0),51)[0]==0x3f11000,'slow path')
    require([bytes.fromhex(x[1]) for x in constants[0x648a3a8]['references']]==
            [b'limits',b'schema',b'state',b'hip3_backstop_liquidator_state',b'ss',b'df'],'Hip3 fields')
    require(len(body)==9794 and len(records)==2,'extents')
    print('checked 24 constants, 29 switch entries, 40 helper bodies, 8 helper gaps')
    print('PASS placement, omitted-field and opcode controls, descriptor, call and TLS mutations')
    doc = dict(target_sha256=HIGH['SHA'],records=records,sites=SITES,dispatch=DISPATCH,
               constants=constants,helpers=helpers,gaps=gaps,got=got)
    # ThinLTO adds path-dependent module IDs to private names. Canonicalize
    # them only in the report, after all comparisons and symbol lookups.
    ids = {}
    def module(match):
        return '.llvm.module'+str(ids.setdefault(match[0],len(ids)))
    report = json.dumps(doc,sort_keys=True,separators=(',',':'))
    return body,re.sub(r'\.llvm\.[0-9]+',module,report)+'\n'


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        dest = Path(tmp)/'build'
        build(dest)
        body,text = collect(dest)
    if sys.argv[1:]==['--write']:
        (HERE/'bodies.bin').write_bytes(body)
        (HERE/'census.json').write_text(text, encoding="utf-8")
    elif sys.argv[1:] or body!=(HERE/'bodies.bin').read_bytes() or text!=(HERE/'census.json').read_text(encoding="utf-8"):
        raise SystemExit('usage: census.py [--write], or stale packet')
