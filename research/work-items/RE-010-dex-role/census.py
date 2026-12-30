"""RE-010 #3920. Outcome template role and sideNames writers, node #115."""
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
    vendor = ROOT/'src/global-constants/vendor/serde_json-1.0.152'
    probe = tmp/'harness'
    shutil.copytree(HARNESS,probe)
    for path in ('Cargo.lock','Cargo.toml','l/Cargo.toml'):
        f = probe/path
        f.write_text(f.read_text(encoding="utf-8").replace('node-runtime/vendor/serde_json','global-constants/vendor/serde_json')
                     .replace('1.0.154','1.0.152'), encoding="utf-8")

    shutil.copyfile(HERE/'role.rs',probe/'l/src/lib.rs')
    flags = ['-C','save-temps','-C','symbol-mangling-version=v0','-C','llvm-args=-import-instr-limit=100',
             f'--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json']
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(tmp),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo','+1.95.0','build','--config',
                    'profile.release.package.alt_state_decode.codegen-units=24',
                    '--release','--offline','--locked','-j5'],cwd=probe,env=env,check=True)


WINDOW_PREFIX = 'node115-dex-template-role-'
A, PAIR = 0x44be0a0, 0x466da10
# ELF VA -> relocation offset -> observed destination, including GOT slots.
SITES = {
    0x43ce100: {151:0x64df508, 222:0x43bd910, 294:0x46708b0, 475:0x43bd910, 525:0x43bd910,
                586:0x43bd910, 632:0x43bd910, 665:0x43bd910, 698:0x43bd910, 714:0x648cff8,
                720:0x64df520,},
    0x45016b0: {154:0x64df508, 193:0x43bd910, 311:0x64df508, 382:0x43bd910, 472:0x43bd910,
                488:0x7d247d, 495:0x648de58, 506:0x64df730, 533:0x43bd910, 569:0x43bd910,
                605:0x43bd910, 621:0x648cfe0, 627:0x64df848,},
    0x44be0a0: {73:0x459478, 86:0x46708b0, 129:0x7d1925, 142:0x43ce100, 168:0x7d1936,
                181:0x43ce100, 245:0x7d15ef, 263:0x466da10, 320:0x7d0af0, 338:0x4647370,
                357:0x45016b0, 389:0x43bd910, 422:0x43bd910, 438:0x7d247d, 445:0x648de40,
                456:0x64df730,},
    0x43bd910: {19:0x64df498, 96:0x43bd550, 138:0x64df498,},
    0x46708b0: {20:0x64e13d8, 27:0x64e13e0, 136:0x64df508, 159:0x64e13e0, 338:0x43bd910,
                385:0x43bd910, 392:0x64e13e0, 431:0x43bd910, 485:0x64df508, 535:0x43bd910,},
    0x4713ba0: {159:0x64df508, 241:0x43bd910, 315:0x46708b0, 361:0x7db8e6, 368:0x6493ab8,
                379:0x64df730, 403:0x43bd910, 436:0x43bd910, 469:0x43bd910, 506:0x43bd910,},
    0x4647370: {15:0x4713ba0, 117:0x46708b0, 171:0x7db8e6, 178:0x6493ad0, 189:0x64df730,
                213:0x43bd910, 255:0x43bd910, 294:0x43bd910,},
    0x466da10: {23:0x4713ba0, 188:0x64df508, 253:0x43bd910, 321:0x46708b0, 428:0x64df508,
                455:0x43bd910, 563:0x46708b0, 674:0x64df508, 701:0x43bd910, 819:0x7db8e6,
                826:0x6493ad0, 837:0x64df730, 861:0x43bd910, 897:0x43bd910, 933:0x43bd910,
                975:0x43bd910, 1014:0x43bd910, 1050:0x43bd910, 1092:0x43bd910, 1131:0x43bd910,
                1167:0x43bd910, 1203:0x43bd910, 1219:0x6493860, 1225:0x64df520, 1232:0x6493890,
                1238:0x64df848,},
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i,r in enumerate(records):
        a = r['start']
        label = 'Outcome template role pretty JSON writer' if a==A else 'Pretty JSON serialize_entry for two side names'
        row = dict(id=WINDOW_PREFIX+format(a,'x'), component='dex-registry', target='node115',
                   label=f'{label} ({a:#x})', evidence=doc, start=a, end=r['end'],
                   target_body_sha256=r['target_body_sha256'],
                   source=dict(path=body, encoding='binary', offset=r['source_offset'], length=r['end']-a,
                               body_sha256=r['source_body_sha256']),
                   source_kind='first-party clean-room rebuild',
                   boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC',
                   relocations=dict(path=doc, pointer=['records',i,'relocations']))
        if a==PAIR:
            row.update(dependency='vendored-crates',source_kind='Published serde_core instantiated by independent Rust')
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

    # The parent has the same role call offset as a longer action-wire sibling.
    # Decode the actual edge, including the target-specific displacement.
    parent = target(0x44b9c50)
    def reaches(code):
        return code[206]==0xe8 and 0x44b9c50+211+struct.unpack_from('<i',code,207)[0]==A
    require(len(parent)==561 and reaches(parent) and not reaches(HIGH['flipped'](parent,207)),'parent')
    require(len(target(0x2906f90))==582 and len(target(A))==460,'sibling')
    print('0x44b9c50 +206',parent[206:211].hex(),hex(A),'sibling extent 582')
    imports = {0x64df730:(0x1680e60,'5panic'),0x64df520:(0x1681da0,'panic_const_add_overflow'),
               0x64df848:(0x1681e40,'panic_const_sub_overflow')}
    dyn = elf.get_section_by_name('.dynsym')
    entry, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df508]
    require(entry['r_info_type']==6 and entry['r_addend']==0 and
            dyn.get_symbol(entry['r_info_sym']).name=='memcpy','memcpy')
    constants,got,external = {},{},{}
    bindings = {}
    checked = {}
    root, = [(obj,name) for obj,name in funcs if 'TemplateRole' in name and 'PrettyFormatter' in name
             and 'Serialize9serialize' in name]
    bindings[A] = root
    for a in (A,PAIR,0x4647370,0x43ce100,0x45016b0,0x4713ba0,0x46708b0,0x43bd910):
        obj,name = bindings[a]
        rec = checked[a] = compare(a,obj,name,a in (A,PAIR))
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
                if d==0x43bd550:
                    require('finish_grow' in n,'grow')
                    external[d] = n
                else:
                    owner = obj if (obj,n) in funcs else defs[n][0]
                    require(bindings.setdefault(d,(owner,n))==(owner,n),('function binding',hex(d)))
            elif k==9:
                if d==0x64df508:
                    require(key=='memcpy','import')
                elif d in imports:
                    addr,suffix = imports[d]
                    require(key.endswith(suffix) and relative[d]==addr,'panic')
                    got[d] = addr
                elif d==0x64df498:
                    require(key.endswith('handle_error') and relative[d] in frames,'allocation error')
                    got[d] = relative[d]
                else:
                    label,size = {0x64e13d8:('ESCAPE',256),0x64e13e0:('HEX_DIGITS',16)}[d]
                    owner,symbol = defs[key]
                    section = owner.get_section(symbol['st_shndx'])
                    require(key.endswith(label) and symbol['st_size']==size,'escape table')
                    pos = symbol['st_value']
                    value = section.data()[pos:pos+size]
                    require(value==read(elf,relative[d],size,'.rodata'),'escape bytes')
                    constants[relative[d]] = [value.hex()]
                    got[d] = relative[d]
            else:
                require(k==2,'data')
                owner = obj
                if t is None:
                    owner,symbol = defs[key]
                    t = owner.get_section(symbol['st_shndx'])
                    require(symbol['st_value']==0 and symbol['st_size']==t.data_size,'standalone constant')
                value = literal(owner,t,elf,d,relative)
                require(constants.setdefault(d,value)==value,'constant')
        require(not todo and placed==target(a),('placement',hex(a)))
        if a in (A,PAIR):
            for i in SITES[a]:
                bad = HIGH['flipped'](target(a),i)
                require(bp.compare(sec.data(),bad,rec['relocations'])['relocation_qualified']
                        and bad!=placed,'mutation')
    require(set(checked)==set(bindings)==set(SITES),'call closure')
    require('serialize_entryeT' in bindings[PAIR][1] and 'TemplateText' in bindings[PAIR][1],'pair')
    require('serialize_entryeN' in bindings[0x4647370][1],'single')
    labels = [constants[d][0] for d in (0x7d1925,0x459478,0x7d1936,0x7d15ef,0x7d0af0)]
    require(labels==['standaloneOutcome','question','questionOutcome','sideNames','parent'],'labels')
    require(constants[0x648de40][1:3]==[747,42],'variant panic')
    print('labels',labels)
    print('placed',len(checked),'functions',sum(map(len,SITES.values())),'fields',
          len(constants),'constants',len(got),'relative slots')
    print('PASS caller, omission, opcode and placed-field mutation controls')
    body = b''
    records = []
    for a in (A,PAIR):
        rec = checked.pop(a)
        rec['source_offset'] = len(body)
        records.append(rec)
        body += funcs[bindings[a]][1].data()
    doc = dict(target_sha256=HIGH['SHA'],records=records,sites=SITES,helpers=checked,constants=constants,
               parent_call=parent[206:211].hex(),got=got,external=external)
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
