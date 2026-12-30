"""RE-010 #3920. JSON dispatch drop glue, node #115."""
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
WINDOW_PREFIX = 'node115-dex-hip3-drops-'
A,B,PARENT = 0x44e0e10,0x44e3970,0x449f8d0
SITES = {
    A:{0x44e0cd0:[128],0x64df4a0:[144,219,244,331,375,396,488,699,741,777],
       0x44e3970:[256,789],0x3908620:[439],0x39340c0:[465],0x390d330:[599],
       0x647a820:[626,650],0x647a910:[635,659],0x64df520:[641,665],
       0x44e5240:[707],0x63f0a50:[749,835],0x44dd560:[801],0x44df040:[815],
       0x392e0b0:[827],0x64df4c0:[841]},
    B:{0x64df4a0:[70,292],0x390e8f0:[183],0x3908620:[343],0x44dd2b0:[376],
       0x63f0a50:[384],0x64df4c0:[390]},
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i,r in enumerate(records):
        a = r['start']
        row = dict(id=WINDOW_PREFIX+format(a,'x'), component='foundation', dependency='rust-core', target='node115',
                   label='drop_in_place '+('MainOrHip3' if a==A else 'Option<Hip3StarState>'),
                   evidence=doc, start=a, end=r['end'], target_body_sha256=r['target_body_sha256'],
                   source=dict(path=body, encoding='binary', offset=r['source_offset'], length=r['end']-a,
                               body_sha256=r['source_body_sha256']),
                   source_kind='sysroot and published-crate rebuild',
                   boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO drop_in_place STT_FUNC',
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
    for line in ('contexts::<Hip3StarState>(b);','jsons::<Hip3StarState>(b);'):
        if text.count(line)!=1:
            raise ValueError(line)
        text = text.replace(line,'')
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
    from tree import ELFFile,bp,read,digest,require,literal,unwind,eh_frame_records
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

    got = {0x64df4a0:0x635de30,0x64df4c0:0x1680cab,0x64df520:0x1681da0}
    require(all(relative[k]==v for k,v in got.items()),'GOT')
    plt = read(elf,0x63f0a50,6,'.plt')
    resume, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
               if r['r_offset']==0x64ee178 and r['r_info_type']==7]
    require(plt[:2]==b'\xff\x25' and 0x63f0a56+struct.unpack_from('<i',plt,2)[0]==resume['r_offset']
            and elf.get_section_by_name('.dynsym').get_symbol(resume['r_info_sym']).name=='_Unwind_Resume','PLT')

    caller = compare(PARENT,select(822))
    edges = [r for r in caller['relocations'] if 'drop_in_place' in r['symbol'] and 'MainOrHip3' in r['symbol']]
    require([r['offset'] for r in edges]==[543,761,804],'caller')
    root, = {code_name(r['symbol']) for r in edges}
    for r in edges:
        i = r['offset']
        require(r['kind']==4 and r['addend']==-4 and target(PARENT)[i-1]==0xe8 and
                PARENT+i+4+struct.unpack_from('<i',target(PARENT),i)[0]==A,'incoming call')
    keys = {A:root}
    records,body = [],b''
    data,helpers,gaps = {},{},{}
    for a in (A,B):
        name = keys[a]
        rec = compare(a,name,True)
        rec['source_offset'] = len(body)
        records.append(rec)
        obj,sec = funcs[name]
        body += sec.data()
        placed = bytearray(sec.data())
        sites = {i:v for v,offsets in SITES[a].items() for i in offsets}
        for r,item in fields(obj,sec):
            i,k,sym = r['offset'],r['kind'],r['symbol']
            dest = sites.pop(i)
            require(placed[i:i+4]==bytes(4) and r['addend']==-4 and r['symbol_offset']==0,'RELA')
            struct.pack_into('<i',placed,i,dest-a-i-4)
            if k==2:
                owner,s = defs[sym]
                require(s['st_value']==0 and relative[dest]==0x43b901,'Location')
                data[hex(dest)] = literal(owner,owner.get_section(s['st_shndx']),elf,dest,relative)
                continue
            if k==9:
                dest = got[dest]
                if dest==0x635de30:
                    require(sym=='_rjem_sdallocx','allocator')
                    continue
            else:
                require(k==4 and placed[i-1]==0xe8,'direct call')
                if dest==0x63f0a50:
                    require(sym=='_Unwind_Resume','resume')
                    continue
            key = code_name(sym)
            if dest==B:
                require('Option' in key and 'Hip3StarState' in key and keys.setdefault(B,key)==key,'star option')
            else:
                helpers.setdefault(dest,set()).add(key)
        require(not sites and placed==target(a),'all placements')
        for i in ([256,626,789] if a==A else [70,376]):
            bad = HIGH['flipped'](target(a),i)
            require(bp.compare(sec.data(),bad,rec['relocations'])['relocation_qualified'] and bad!=placed,'mutation')
    checks = {}
    for d,names in sorted(helpers.items()):
        for key in sorted(names):
            obj,sec = funcs[key]
            if d in (0x3908620,0x390d330,0x390e8f0,0x39340c0):
                rel = [r for r,_ in fields(obj,sec)]
                diff = None
                if sec.data_size==len(target(d)):
                    diff = bp.compare(sec.data(),target(d),rel)['non_relocation_difference_offsets']
                print('gap',hex(d),sec.data_size,len(target(d)),'differences',None if diff is None else len(diff))
                require(diff is None or diff,'unexpected tree match')
                gaps.setdefault(hex(d),[]).append(dict(symbol=key,size=sec.data_size,differences=diff))
            else:
                require(len(names)==1,'duplicate helper')
                checks[hex(d)] = compare(d,key)
    require(len(checks)==8 and len(gaps)==4 and len(gaps['0x3908620'])==2,'helper inventory')
    require(len(body)==1239 and len(data)==2,'extents and locations')
    print('PASS three caller edges, two option drops, two Locations, placement, omission and opcode controls')
    doc = dict(target_sha256=HIGH['SHA'],records=records,sites=SITES,caller=caller,
               locations=data,helpers=checks,gaps=gaps,got=got)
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
