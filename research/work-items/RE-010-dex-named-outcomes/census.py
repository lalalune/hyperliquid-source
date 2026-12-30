"""RE-010 #3920. RegisterQuestion named outcomes, node #115."""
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
HARNESS = ITEMS/'RE-007-node115-dex-registry-identity-batch-10/harness'
HIGH = runpy.run_path(str(ITEMS/'RE-010-dex-hip3-visitor/census.py'))


def build(tmp):

    probe = tmp/'harness'
    shutil.copytree(HARNESS,probe)
    shutil.copyfile(HERE/'questions.rs',probe/'l/src/lib.rs')
    vendor = 'src/node-runtime/vendor/rmp-serde-1.3.0'
    shutil.copytree(ROOT/vendor,probe/'rmp-local')
    manifest = probe/'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('../../../../'+vendor,'rmp-local'), encoding="utf-8")
    rmp = 'src/node115-db/vendor/rmp-0.8.14'
    shutil.copytree(ROOT/rmp,probe/'rmp814')
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('../../../../'+rmp,'rmp814'), encoding="utf-8")
    marker = probe/'rmp814/src/encode/mod.rs'
    marker.write_text(marker.read_text(encoding="utf-8").replace('\nfn write_marker<','\n#[inline] fn write_marker<'), encoding="utf-8")
    encode = probe/'rmp-local/src/encode.rs'
    text = encode.read_text(encoding="utf-8")
    signature = 'fn from(se: &Serializer<W, C>) -> Self {'
    if text.count(signature)!=1:
        raise ValueError('UnknownLengthCompound constructor')
    encode.write_text(text.replace(signature,'#[inline(always)] '+signature), encoding="utf-8")
    flags = ['-C','save-temps','-C','symbol-mangling-version=v0','-C','llvm-args=-import-instr-limit=100',
             '--remap-path-prefix=rmp-local=/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde']
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(tmp),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo','+1.95.0','build','--config',
                    'profile.release.package.alt_state_decode.codegen-units=24',
                    '--release','--offline','--locked','-j5'],cwd=probe,env=env,check=True)



WINDOW_PREFIX = 'node115-dex-named-outcomes-'
A,B = 0x2272770,0x22755b0
DIRECT,FALLIBLE = 0x29090a0,0x2909480
SITES = {
    0x2272770: {139:0x25e7c10, 258:0x25e8bf0, 280:0x25e8bf0, 345:0x64df4a0, 397:0x64df480,
                580:0x25e8bf0, 606:0x25e8bf0, 654:0x231e050, 684:0x5e90a1, 765:0x25e8bf0,
                791:0x25e8bf0, 859:0x25e8bf0, 885:0x25e8bf0, 962:0x231e050, 995:0x231e050,
                1053:0x227e1b0, 1098:0x231e050, 1114:0x642c1e0, 1120:0x64df520, 1138:0x64df498,
                1168:0x64df4a0, 1176:0x63f0a50,},
    0x22755b0: {155:0x25e7940, 241:0x25e7940, 274:0x25e8750, 302:0x25e8750, 368:0x64df480,
                478:0x5e90a1, 588:0x25e7940, 619:0x25e8750, 645:0x25e8750, 707:0x227e2e0,
                791:0x25e8bf0, 817:0x25e8bf0, 872:0x231e050, 913:0x25e7940, 940:0x25e8750,
                962:0x25e8750, 1061:0x64df4a0, 1086:0x642c1e0, 1092:0x64df520, 1110:0x64df498,
                1140:0x64df4a0, 1148:0x63f0a50,},
    0x29090a0: {164:0x25e9f10, 233:0x5ffb82, 245:0x5ffb78, 324:0x25e8bf0, 350:0x25e8bf0,
                418:0x5ffb9c, 430:0x5ffb92, 482:0x25e8bf0, 504:0x25e8bf0, 524:0x5ffbac,
                537:0x25e8bf0, 554:0x5eebc4, 575:0x2272770, 685:0x231e050, 718:0x231e050,
                754:0x231e050, 791:0x231e050, 824:0x231e050, 860:0x231e050, 897:0x231e050,
                930:0x231e050, 966:0x231e050,},
    0x2909480: {48:0x25e7670, 95:0x25e7940, 119:0x5ffb51, 132:0x25e8750, 157:0x25e9c70,
                185:0x5ffb78, 198:0x25e8750, 224:0x25e7940, 254:0x25e8750, 280:0x25e8750,
                304:0x5ffb92, 317:0x25e8750, 343:0x25e7940, 369:0x25e8750, 391:0x25e8750,
                411:0x5ffbac, 424:0x25e8750, 441:0x5eebc4, 460:0x22755b0,},
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i,r in enumerate(records):
        a = r['start']
        label = 'RegisterQuestion owned MessagePack vector of name-description pairs' if a==A else 'RegisterQuestion fallible MessagePack vector of name-description pairs'
        row = dict(id=WINDOW_PREFIX+format(a,'x'), component='dex-registry', target='node115',
                   label=f'{label} ({a:#x})', evidence=doc, start=a, end=r['end'],
                   target_body_sha256=r['target_body_sha256'],
                   source=dict(path=body, encoding='binary', offset=r['source_offset'], length=r['end']-a,
                               body_sha256=r['source_body_sha256']),
                   dependency='vendored-crates', source_kind='Published rmp-serde instantiated by independent Rust',
                   boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC',
                   relocations=dict(path=doc, pointer=['records',i,'relocations']))
        windows.append(row)
    return dict(evidence_sha256={body:bodies_sha,doc:census_sha},windows=windows)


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
    locals_by_obj = {}
    for path in sorted((tmp/'release/deps').glob('alt_state_decode_bin-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym.name and isinstance(sym['st_shndx'],int):
                locals_by_obj[obj,sym.name] = sym
                if sym['st_info']['bind']!='STB_LOCAL':
                    defs[sym.name] = (obj,sym)
                if sym['st_info']['type']=='STT_FUNC':
                    funcs[obj,sym.name] = (obj,obj.get_section(sym['st_shndx']))

    def target(a):
        return read(elf,a,frames[a]['end']-a,'.text')

    def code_name(name):
        return name.removeprefix('.text.unlikely.').removeprefix('.text.')

    def compare(a,obj,name,root=False):
        obj,sec = funcs[obj,name]
        src,tgt = sec.data(),target(a)
        sy = locals_by_obj[obj,name]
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

    got = {0x64df480:(0x6355830,'_rjem_malloc'),0x64df4a0:(0x635de30,'_rjem_sdallocx'),
           0x64df520:(0x1681da0,'panic_const_add_overflow'),0x64df498:(0x141e264,'handle_error')}
    require(all(relative[k]==v for k,(v,_) in got.items()),'GOT')
    plt = read(elf,0x63f0a50,6,'.plt')
    resume, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
               if r['r_offset']==0x64ee178 and r['r_info_type']==7]
    require(plt[:2]==b'\xff\x25' and 0x63f0a56+struct.unpack_from('<i',plt,2)[0]==resume['r_offset']
            and elf.get_section_by_name('.dynsym').get_symbol(resume['r_info_sym']).name=='_Unwind_Resume','PLT')

    bindings,checked,constants = {},{},{}
    for a in (DIRECT,FALLIBLE):
        bindings[a], = [(o,n) for o,n in funcs if 'RegisterQuestion' in n and 'Serialize9serialize' in n
                        and 'StructMapConfig' not in n and ('FallibleWriter' in n)==(a==FALLIBLE)]
    for a in (DIRECT,FALLIBLE,A,B):
        obj,name = bindings[a]
        if a in (A,B):
            require('serialize_newtype_struct' in name and 'names4Pair' in name and
                    ('FallibleWriter' in name)==(a==B),'pair edge')
        rec = checked[a] = compare(a,obj,name,True)
        sec = funcs[obj,name][1]
        placed = bytearray(sec.data())
        todo = SITES[a].copy()
        for r,t in fields(obj,sec):
            i,k,key = r['offset'],r['kind'],r['symbol']
            d = todo.pop(i)
            delta = 10 if a==DIRECT and i in (233,418) else 0
            require(placed[i:i+4]==bytes(4) and r['addend']==delta-4 and r['symbol_offset']==0,'RELA')
            struct.pack_into('<i',placed,i,d-a-i-4)
            if k==4:
                require(placed[i-1] in (0xe8,0xe9),'call or tail')
                n = code_name(key)
                if d==0x63f0a50:
                    require(n=='_Unwind_Resume','resume')
                else:
                    owner = obj if (obj,n) in funcs else defs[n][0]
                    require(bindings.setdefault(d,(owner,n))==(owner,n),('function binding',hex(d)))
            elif k==9:
                require(key.endswith(got[d][1]),'slot')
            else:
                require(k==2 and t is not None,'data')
                value = literal(obj,t,elf,d-delta,relative)
                require(constants.setdefault(d-delta,value)==value,'constant')
        require(not todo and placed==target(a),('placement',hex(a)))
        for i in SITES[a]:
            bad = HIGH['flipped'](target(a),i)
            require(bp.compare(sec.data(),bad,rec['relocations'])['relocation_qualified']
                    and bad!=placed,'mutation')
    require(constants[0x642c1e0][1:3]==[525,17] and constants[0x5e90a1]==['expected tuple'],'errors')
    require(constants[0x5ffbac]==['namedOutcomes'] and constants[0x5eebc4]==['UnvalidatedCollection'],'field')
    helpers,gaps = {},{}
    for d,(obj,n) in sorted(bindings.items()):
        if d in checked:
            continue
        sec = funcs[obj,n][1]
        if sec.data_size!=len(target(d)):
            print('extent',hex(d),sec.data_size,len(target(d)))
            gaps[d] = [n,sec.data_size,len(target(d))]
        else:
            helpers[d] = compare(d,obj,n)
    require(set(gaps)=={0x25e8750,0x25e9c70} and len(helpers)==8,"helper coverage")
    # Independently linked bodies from RE-002 cover the two size misses.
    # Check every existing placement without extending the registration.
    enc = ITEMS/'RE-002-node115-rmp-encode-link'
    archive = (enc/'linked-code.bin').read_bytes()
    link = json.loads((enc/'linked-comparison.json').read_bytes())
    require(link['target_sha256']==HIGH['SHA'],'linked target')
    for d,method in [(0x25e8750,'write_str'),(0x25e9c70,'write_uint')]:
        row, = [v for v in link['records'] if v['id']==f'node115-w20-rmp-serde-a-{d:x}']
        require(method in row['symbol'] and method in gaps[d][0],'helper identity')
        pos = row['offset']
        code = archive[pos:pos+row['length']]
        require(code==target(d) and digest(code)==row['sha256'],'linked body')
        control = bytearray(code)
        for f in row['fields']:
            off = f['offset']
            require(f['kind'] in (4,9) and f['addend']==-4,'helper RELA')
            require(d+off+4+struct.unpack_from('<i',code,off)[0]==f['destination'],'helper placement')
            struct.pack_into('<i',control,off,f['control_destination']-d-off-4)
        require(sum(a!=b for a,b in zip(code,control))==row['control_mismatches']>0,'linked control')
        print('RE-002',hex(d),len(code),'placed',len(row['fields']),'fields',row['control_mismatches'],'control differences')
    print('placed',len(checked),'functions',sum(map(len,SITES.values())),'fields',
          len(constants),'constants',len(got),'relative slots')
    print('PASS parent edges, omissions, opcode and placed-field mutations')
    body = b''
    records = []
    for a in (A,B):
        rec = checked.pop(a)
        rec['source_offset'] = len(body)
        records.append(rec)
        body += funcs[bindings[a]][1].data()
    doc = dict(target_sha256=HIGH['SHA'],records=records,sites=SITES,helpers=helpers,
               parents=checked,constants=constants,got=got,gaps=gaps)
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
