"""RE-010 #3920. DexMetadata optional state destructor, node #115."""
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
HARNESS = ITEMS/'RE-001-node115-upper-l1map-drop-variants/harness'
HIGH = runpy.run_path(str(ITEMS/'RE-010-dex-hip3-visitor/census.py'))
WINDOW_PREFIX = 'node115-dex-hip3-option-'
A = 0x4e51e10
SITES = {57:0x64df4a0, 68:0x5245d40, 99:0x52448f0, 124:0x64df4a0,
         147:0x4e4d860, 155:0x63f0a50, 161:0x64df4c0}
PARENTS = {0x549cea0:[102,820],0x549d300:[199,909],0x549d760:[485,1069]}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i,r in enumerate(records):
        a = r['start']
        row = dict(id=WINDOW_PREFIX+format(a,'x'), component='foundation', dependency='rust-core', target='node115',
                   label='drop_in_place Option<Hip3StarState>, 22- and 16-byte rows',
                   evidence=doc, start=a, end=r['end'], target_body_sha256=r['target_body_sha256'],
                   source=dict(path=body, encoding='binary', offset=r['source_offset'], length=r['end']-a,
                               body_sha256=r['source_body_sha256']),
                   source_kind='sysroot and published-crate rebuild',
                   boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO drop_in_place STT_FUNC',
                   relocations=dict(path=doc, pointer=['records',i,'relocations']))
        windows.append(row)
    return dict(evidence_sha256={body:bodies_sha,doc:census_sha},windows=windows)


def build(tmp):
    probe = tmp/'harness'
    shutil.copytree(HARNESS,probe)
    main = probe/'bin/src/main.rs'
    src = main.read_text(encoding="utf-8")
    main.write_text(src[src.index('use core'):src.index('pub fn run')]+(HERE/'state.rs').read_text(encoding="utf-8")+
                    '\n'+src[src.index('#[global_allocator]'):], encoding="utf-8")
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(tmp),
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS='2',RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
    subprocess.run(['cargo','+1.95.0','build','--offline','--locked','--release','-j5'],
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
    for path in sorted((tmp/'release/deps').glob('hl_l1mapdrop_bin-*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym.name and isinstance(sym['st_shndx'],int):
                defs[sym.name] = (obj,sym)
                if sym['st_info']['type']=='STT_FUNC':
                    funcs[sym.name] = (obj,obj.get_section(sym['st_shndx']))

    def target(a):
        return read(elf,a,frames[a]['end']-a,'.text')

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

    got = {0x64df4a0:0x635de30,0x64df4c0:0x1680cab,0x64df830:0x1680c10,0x64e1f28:0x1680e40}
    require(all(relative[k]==v for k,v in got.items()),'GOT')
    plt = read(elf,0x63f0a50,6,'.plt')
    resume, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
               if r['r_offset']==0x64ee178 and r['r_info_type']==7]
    require(plt[:2]==b'\xff\x25' and 0x63f0a56+struct.unpack_from('<i',plt,2)[0]==resume['r_offset']
            and elf.get_section_by_name('.dynsym').get_symbol(resume['r_info_sym']).name=='_Unwind_Resume','PLT')

    # Recheck all six incoming edges in the existing encoder comparisons.
    prior = json.loads((ITEMS/'RE-007-node115-dex-registry-identity-batch-4/records.json').read_bytes())
    require(prior['target_sha256']==HIGH['SHA'],'encoder digest')
    for caller,offsets in PARENTS.items():
        rec, = [r for r in prior['records'] if r['start']==caller]
        code = target(caller)
        require(rec['end']==frames[caller]['end'] and rec['target_body_sha256']==digest(code),'encoder')
        rows = [r for r in rec['relocations'] if r['destination']==hex(A)]
        require([r['offset'] for r in rows]==offsets,'incoming')
        for r in rows:
            i = r['offset']
            require('drop_in_place' in r['symbol'] and 'SettleState' in r['symbol'] and code[i-1]==0xe8 and
                    caller+i+4+struct.unpack_from('<i',code,i)[0]==A,'incoming call')
    name, = [n for n in funcs if 'drop_in_place' in n and 'Hip3StarState' in n and 'Option' in n]
    rec = compare(A,name,True)
    rec['source_offset'] = 0
    obj,sec = funcs[name]
    body = sec.data()
    placed = bytearray(body)
    sites = SITES.copy()
    helpers = {}
    for r,t in fields(obj,sec):
        i,k,sym = r['offset'],r['kind'],r['symbol']
        dest = sites.pop(i)
        require(placed[i:i+4]==bytes(4) and r['addend']==-4 and r['symbol_offset']==0,'RELA')
        struct.pack_into('<i',placed,i,dest-A-i-4)
        if k==9:
            require(placed[i-2:i] in (bytes.fromhex('ff15'),bytes.fromhex('ff25')),'indirect')
            if dest==0x64df4a0:
                require(sym=='_rjem_sdallocx','allocator')
                continue
            dest = got[dest]
        else:
            require(k==4 and placed[i-1]==(0xe9 if i==99 else 0xe8),'direct branch')
            if dest==0x63f0a50:
                require(sym=='_Unwind_Resume','unwind')
                continue
        key = code_name(sym)
        helpers[hex(dest)] = compare(dest,key)
    require(not sites and placed==target(A),'placement')
    for i in SITES:
        bad = HIGH['flipped'](target(A),i)
        require(bp.compare(body,bad,rec['relocations'])['relocation_qualified'] and bad!=placed,'mutation')
    trees = {51:0x64df4a0,690:0x64df4a0,781:0x64df4a0,824:0x64df4a0,831:0x64a36e8,837:0x64df830}
    expected = {0x5245d40:trees,0x52448f0:trees,0x4e4d860:{16:0x52448f0,34:0x64df4a0},
                0x1680cab:{7:0x46e9bd,16:0x64e1f28}}
    require('Hip3ApprovedUserState' in helpers['0x5245d40']['symbol'] and
            'BTreeMapyy' in helpers['0x52448f0']['symbol'],'map assignments')
    data = {}
    for a,refs in expected.items():
        owner,section = funcs[helpers[hex(a)]['symbol']]
        placed = bytearray(section.data())
        todo = refs.copy()
        for r,t in fields(owner,section):
            i,k,key = r['offset'],r['kind'],r['symbol']
            d = todo.pop(i)
            require(placed[i:i+4]==bytes(4) and r['addend']==-4 and r['symbol_offset']==0,'helper RELA')
            struct.pack_into('<i',placed,i,d-a-i-4)
            if d in (0x64a36e8,0x46e9bd):
                require(k==2,'literal')
                data[hex(d)] = literal(owner,t,elf,d,relative)
            elif d==0x52448f0:
                require(k==4 and code_name(key)==helpers[hex(d)]['symbol'],'second tree on unwind')
            else:
                token = {0x64df4a0:'_rjem_sdallocx',0x64df830:'unwrap_failed',
                         0x64e1f28:'panic_nounwind_nobacktrace'}[d]
                require(k==9 and key.endswith(token),'helper GOT')
        require(not todo and placed==target(a),'helper placement')
    print('data',data)
    print('PASS six incoming sites, seven root fields, four helper placements, two literals, omission and mutation controls')
    doc = dict(target_sha256=HIGH['SHA'],records=[rec],sites=SITES,parents=PARENTS,got=got,
               helpers=helpers,helper_sites=expected,data=data)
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
