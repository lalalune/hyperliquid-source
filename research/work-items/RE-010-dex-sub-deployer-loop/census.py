"""RE-010 #3920. HIP-3 sub-deployer association, node #115."""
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
    shutil.copyfile(HERE/'association.rs',probe/'l/src/lib.rs')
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



WINDOW_PREFIX = 'node115-dex-sub-deployer-loop-'
PARENT,A = 0x2d578d0,0x2255a40
SITES = {
    PARENT: {205:A},
    A: {152:0x25e7940,195:0x64df480,505:0x23896a0,606:0x25e7940,655:0x22927f0,
        732:0x25e7940,797:0x2bc8a50,823:0x2296e80,845:0x22997f0,979:0x64df4a0,
        1038:0x227e2e0,1133:0x64df4a0,1161:0x642c1e0,1167:0x64df520,1185:0x64df498,
        1218:0x63f0a50,1231:0x64df4a0,1272:0x64df4a0,1280:0x63f0a50}
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i,r in enumerate(records):
        a = r['start']
        label = 'HIP-3 sub_deployers fallible MessagePack sequence loop'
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
    def association(key):
        (o,n), = [(o,n) for o,n in funcs if '5AssocNt' in n and 'Probe' not in n and '10SerializerQNt' in n and key in n and
                  'FallibleWriter' in n and 'Serialize9serialize' in n and '8BTreeSet' in n]
        return o,n

    bindings[PARENT] = association('16Hip3DeployAction')
    for a in (PARENT,A):
        obj,name = bindings[a]
        if a==A:
            require('collect_seq' in name and 'AssocIter' in name and
                    '16Hip3DeployAction' in name and 'FallibleWriter' in name,'iterator edge')
        rec = checked[a] = compare(a,obj,name,True)
        sec = funcs[obj,name][1]
        placed = bytearray(sec.data())
        todo = SITES[a].copy()
        for r,t in fields(obj,sec):
            i,k,key = r['offset'],r['kind'],r['symbol']
            d = todo.pop(i)
            require(placed[i:i+4]==bytes(4) and r['addend']==-4 and r['symbol_offset']==0,'RELA')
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
                value = literal(obj,t,elf,d,relative)
                require(constants.setdefault(d,value)==value,'constant')
        require(not todo and placed==target(a),('placement',hex(a)))
        for i in SITES[a]:
            bad = HIGH['flipped'](target(a),i)
            require(bp.compare(sec.data(),bad,rec['relocations'])['relocation_qualified']
                    and bad!=placed,'mutation')
    require(constants[0x642c1e0][1:3]==[525,17],'counter location')
    o,n = association('10StarAction')
    for a,offset in [(PARENT,205),(A,797)]:
        rels = [r for r,_ in fields(o,funcs[o,n][1])]
        require(bp.compare(funcs[o,n][1].data(),target(a),rels)['relocation_qualified'],
                'other key shape')
        rel, = [r for r,_ in fields(o,funcs[o,n][1]) if r['offset']==offset]
        n = code_name(rel['symbol'])
        o = o if (o,n) in funcs else defs[n][0]
    other = funcs[o,n][1].data_size
    require('10StarAction' in n and other!=len(target(0x2bc8a50)),'wrong key control')
    print('other key at +797',other,'expected',len(target(0x2bc8a50)))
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
    # Resolve the key writer's data independently of the call displacement.
    obj,n = bindings[0x2bc8a50]
    require('16Hip3DeployAction' in n,'key symbol')
    table = []
    for r,t in fields(obj,funcs[obj,n][1]):
        if r['kind']!=2:
            continue
        i = r['offset']
        dest = 0x2bc8a50+i+4+struct.unpack_from('<i',target(0x2bc8a50),i)[0]
        require(t is not None and r['addend']==-4,'key reference')
        if i!=37:
            # LLVM coalesces setFundingClamps with unrelated constants.
            label = t.data()[r['symbol_offset']:]
            require(label and label==read(elf,dest,len(label),'.rodata'),'action label')
            constants[dest] = [label.decode()]
            continue
        require(dest==0x60942c and t.data_size==64,'key table')
        rels = obj.get_section_by_name('.rela'+t.name)
        for e in rels.iter_relocations():
            off = e['r_offset']
            sym = obj.get_section(rels['sh_link']).get_symbol(e['r_info_sym'])
            require(sym['st_shndx']==locals_by_obj[obj,n]['st_shndx'] and e['r_info_type']==2,'table symbol')
            arm = sym['st_value']+e['r_addend']-off
            disp = struct.unpack('<i',read(elf,dest+off,4,'.rodata'))[0]
            require(0<=arm<785 and 0x2bc8a50+arm==dest+disp and off==4*len(table),'key arm')
            table.append(arm)
    require(len(table)==16 and len(constants)==17,'action labels')
    print('deploy action labels',sorted(v[0] for k,v in constants.items() if k!=0x642c1e0))
    print('switch offsets',table)
    require(set(gaps)=={0x22997f0,0x23896a0} and len(helpers)==5,'helper scope')
    for d,slug in [(0x22997f0,'thinlto-external-slots-link'),(0x23896a0,'wave20-mono-link')]:
        packet = ITEMS/('RE-002-node115-'+slug)
        archive = (packet/'linked-code.bin').read_bytes()
        link = json.loads((packet/'linked-comparison.json').read_bytes())
        require(link['target_sha256']==HIGH['SHA'],'helper digest')
        row, = [v for v in link['records'] if v['id'].endswith(f'-{d:x}')]
        pos = row.get('source_offset',row.get('offset'))
        data = archive[pos:pos+len(target(d))]
        require(digest(data)==row.get('source_body_sha256',row.get('sha256')),'archive')
        if d==0x22997f0:
            require(bp.compare(data,target(d),row['relocations'])['relocation_qualified'],'tuple end')
        else:
            require(data==target(d),'tree next')
        print('RE-002',hex(d),sum(x==y for x,y in zip(data,target(d))),'raw of',len(data))
    print('placed',len(checked),'functions',sum(map(len,SITES.values())),'fields',
          len(constants),'constants',len(got),'relative slots')
    print('PASS parent edges, omissions, opcode and placed-field mutations')
    body = b''
    records = []
    for a in (A,):
        rec = checked.pop(a)
        rec['source_offset'] = len(body)
        records.append(rec)
        body += funcs[bindings[a]][1].data()
    doc = dict(target_sha256=HIGH['SHA'],records=records,sites=SITES,helpers=helpers,
               parents=checked,table=table,constants=constants,got=got,gaps=gaps)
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
