"""RE-010 #3920. Hip3Schema JSON reader, node #115."""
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
WINDOW_PREFIX = 'node115-dex-hip3-schema-'
A, PARENT = 0x3ffbbf0, 0x3fac2d0
# Independently recorded target bases (GOT slots for kind 9) by field offset.
SITES = {
    0x3ef1a90: [141, 3050, 3108, 3167, 3242, 3311, 3404, 3497, 3581, 6924, 6983, 7045, 7104, 7173, 7242, 7300, 7369],
    0x3f479f0: [324],
    0x64e08f8: [413],
    0x443fe60: [453],
    0x7bfe84: [476],
    0x3ef1b00: [1215],
    0x4516dc0: [1265, 1561, 4004, 4173],
    0x3fd1e90: [1444],
    0x3fd60a0: [1692, 1780, 2271, 2581],
    0x3ca1420: [1869, 4342],
    0x64df4a0: [1975, 2986, 4500, 4524, 4669, 4854, 4902, 4929, 5096, 5187, 5506, 8155, 8209, 8245, 8379, 8627, 8658],
    0x3c9abb0: [2028],
    0x39340c0: [2114, 4866],
    0x3f4cb30: [2219, 2526, 2642, 3958, 4127, 4296],
    0x64df508: [2365, 2403, 4982, 5020, 5159, 5230],
    0x3ef3560: [2373],
    0x3f38b20: [2465, 5171],
    0x45a108: [2752, 6688],
    0x46dd7f0: [2786, 3639, 4433, 6197, 6302, 6407, 6512, 6617, 6722, 6827],
    0x4325c4: [2801, 3654, 4448],
    0x46f32c0: [2824, 3667, 4461, 6230, 6335, 6440, 6545, 6650, 6755, 6860],
    0x647b388: [2927, 3698, 5448, 6049, 7381],
    0x647b348: [2934, 3705, 5455, 6056, 7388],
    0x45a8f80: [2944, 3712, 5465, 6066, 7398],
    0x7c1b03: [3605, 6793],
    0x449fd40: [3855],
    0x4592b8: [4399, 6583],
    0x4590c70: [4638],
    0x393fa50: [4804],
    0x3ef34a0: [4990],
    0x3f38460: [5116],
    0x647fb20: [6078],
    0x3ef2ab0: [6094],
    0x4671240: [6108],
    0x7c1b27: [6163],
    0x43351a: [6212, 6317, 6422, 6527, 6632, 6737, 6842],
    0x7c1b0c: [6268],
    0x7c1b1a: [6373],
    0x7c1b36: [6478],
    0x3eef0c0: [7455],
    0x3f27370: [7509, 8109, 8590],
    0x647dd08: [7967, 8085],
    0x64df520: [7973, 8012, 8027, 8091],
    0x647f5e8: [7980, 8021],
    0x64df848: [7986, 7999],
    0x647f5d0: [7993, 8006],
    0x64df4c0: [8117, 8505, 8672],
    0x3f459b0: [8431, 8452, 8473, 8494],
    0x3f46420: [8569],
    0x63f0a50: [8666],
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i,r in enumerate(records):
        a = r['start']
        row = dict(id=WINDOW_PREFIX+format(a,'x'), component='dex-registry', target='node115',
                   label='Hip3Schema JSON struct reader',
                   evidence=doc, start=a, end=r['end'], target_body_sha256=r['target_body_sha256'],
                   source=dict(path=body, encoding='binary', offset=r['source_offset'], length=r['end']-a,
                               body_sha256=r['source_body_sha256']),
                   source_kind='first-party clean-room rebuild',
                   boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO Hip3Schema JSON STT_FUNC',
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
    dex = probe/'l/src/dex.rs'
    text = dex.read_text(encoding="utf-8")
    text=text.replace('#[serde(default)] pub sub_deployers:', '#[serde(default, deserialize_with="sub_deployers")] pub sub_deployers:')
    text+="""
#[inline(always)]
fn sub_deployers<'de,D: Deserializer<'de>>(d:D) -> Result<L1Map<Hip3DeployAction, BTreeSet<User>>, D::Error> {
    Deserialize::deserialize(d)
}
"""
    dex.write_text(text, encoding="utf-8")
    hb = ROOT/'src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2'
    flags = [f'--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json',
             f'--remap-path-prefix={hb}=/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2',
             '-C','save-temps','-C','symbol-mangling-version=v0']
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(tmp),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo','+1.95.0','rustc','-p','alt_state_decode_bin','--config',
                    'profile.release.package.alt_state_decode.codegen-units=64',
                    '--release','--offline','--locked','-j5','--','-C','llvm-args=-import-instr-limit=75'],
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
        name, = [n for n,(_,s) in funcs.items() if 'Hip3Schema' in n and 'StrRead' in n and s.data_size==size]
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

    got = {0x64df4a0:0x635de30,0x64df4c0:0x1680cab,0x64df520:0x1681da0,
           0x64df848:0x1681e40,0x64e08f8:0x5c56b60}
    require(all(relative[k]==v for k,v in got.items()),'GOT')
    for section,slot,kind,token in [('.rela.dyn',0x64df508,6,'memcpy'),('.rela.plt',0x64ee178,7,'_Unwind_Resume')]:
        entry, = [r for r in elf.get_section_by_name(section).iter_relocations() if r['r_offset']==slot]
        require(entry['r_info_type']==kind and entry['r_addend']==0 and
                elf.get_section_by_name('.dynsym').get_symbol(entry['r_info_sym']).name==token,token)
    plt = read(elf,0x63f0a50,6,'.plt')
    require(plt[:2]==b'\xff\x25' and 0x63f0a56+struct.unpack_from('<i',plt,2)[0]==0x64ee178,'resume')
    methods = {0x647b348:(24,0x5c4f180),0x647fb20:(24,0x44dc7f0)}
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
            size = item.data_size-start
        data = item.data()[start:start+size]
        require(len(data)==size>0,('size',hex(d)))
        links = list(fields(obj,item))
        record = constants[d] = dict(symbol=key,bytes=data.hex(),references=[])
        if d==0x7bfe84:
            require(data==bytes(32) and len(links)==8,'jump table')
            for j,(r,sec) in enumerate(links):
                i = 4*j
                dest = A+r['addend']-i
                require(r['kind']==2 and r['offset']==i and sec.name==funcs[select(8676)][1].name
                        and A<=dest<frames[A]['end'] and
                        d+struct.unpack('<i',read(elf,d+i,4,'.rodata'))[0]==dest,'switch')
                record['references'].append(hex(dest))
        elif d<0x1000000:
            require(data==read(elf,d,size,'.rodata'),('literal',hex(d),size))
        else:
            require(data==read(elf,d,size,'.data.rel.ro'),('descriptor',hex(d),data.hex()))
            require(len(links)==1,'pointer count')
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
                    length = struct.unpack_from('<Q',data,i+8)[0]
                    text = sec.data()[pos:pos+length]
                    require(length>0 and len(text)==length and text==read(elf,dest,length,'.rodata'),
                            ('referent',hex(d),hex(dest),length))
                    record['references'].append([hex(dest),text.hex()])

    records,body = [],b''
    for a,size,table in [(A,8676,SITES)]:
        n = select(size)
        require('deserialize_struct' in n,'role')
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
            require(placed[i:i+4]==bytes(4) and r['addend']==-4,'RELA')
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
        for i in (453,476,2028,6078):
            bad = HIGH['flipped'](target(a),i)
            require(bp.compare(sec.data(),bad,rec['relocations'])['relocation_qualified'] and bad!=placed,'mutation')
    for i in (1414,2873):
        caller = target(PARENT)
        require(caller[i-1]==0xe8 and PARENT+i+4+struct.unpack_from('<i',caller,i)[0]==A,'parent')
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
        if d in (0x39340c0,0x393fa50):
            cmp = bp.compare(s.data(),target(d),[r for r,_ in fields(o,s)])
            diff = cmp['non_relocation_difference_offsets']
            require(len(diff)==(14 if d==0x39340c0 else 19),'drop differences')
            gaps[hex(d)] = [key,s.data_size,diff]
            print('different',hex(d),s.data_size,diff)
            continue
        helpers[hex(d)] = compare(d,key)
    require((len(helpers),len(constants),len(gaps))==(25,16,9),'edge counts')
    print('counts',len(helpers),len(constants),len(gaps))
    require(len(body)==8676 and len(records)==1,'extent')
    print('PASS parent, placement, switch, omitted-field and opcode controls, descriptor and call mutations')
    doc = dict(target_sha256=HIGH['SHA'],records=records,sites=SITES,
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
