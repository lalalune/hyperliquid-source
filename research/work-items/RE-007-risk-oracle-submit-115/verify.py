# SPDX-License-Identifier: MIT
"""RE-007 #3916. Replay the reference oracle write loop without running the capture."""
import argparse
import io
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
DURATION = WORK/'RE-007-risk-duration-115'
POLICY = WORK/'RE-007-risk-duration-policy-115'
dur = runpy.run_path(str(DURATION/'verify.py'))
require, sha, code, read, slots, flip, reject = (
    dur[k] for k in ('require','sha','code','read','relmap','flip','fail_if_accepted'))
from byte_progress import compare
from fde_extents import eh_frame_records

LOOP, NEXT, DROP = 0x366f430, 0x390cf80, 0x36d4db0
SIZES = {LOOP:1231, NEXT:938, DROP:90}
# role -> optional relative slot, actual target, FDE length. _Unwind_Resume is a PLT stub.
EDGES = {
    'dying_next': (None, NEXT, 938),
    'config': (0x64e8cc0, 0x4209a50, 290),
    'resolve': (0x64e6dc0, 0x3c43150, 420),
    'discard': (None, 0x36dae30, 842),
    'entry': (None, 0x3cd31a0, 940),
    'ensure': (None, 0x3f189f0, 419),
    'insert': (None, 0x3ce27c0, 1345),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30, 165),
    'cooldown': (None, 0x3ce3ee0, 1308),
    'drop_in_place': (None, DROP, 90),
    '_Unwind_Resume': (None, 0x63f0a50, None),
    'panic_in_cleanup': (0x64df4c0, 0x1680cab, 20),
    'unwrap_failed': (0x64df830, 0x1680c10, 25),
}
ROLES = {
    LOOP: {0x159:'dying_next',0x210:'config',0x26c:'resolve',0x352:'discard',
           0x3b1:'entry',0x3bc:'ensure',0x403:'insert',0x44f:'_rjem_sdallocx',
           0x477:'dying_next',0x49e:'cooldown',0x4bd:'drop_in_place',
           0x4c5:'_Unwind_Resume',0x4cb:'panic_in_cleanup'},
    NEXT: {0xe9:'_rjem_sdallocx',0x12e:'_rjem_sdallocx',0x1f3:'_rjem_sdallocx',
           0x388:'_rjem_sdallocx',0x38f:'first',0x395:'unwrap_failed',
           0x39e:'second',0x3a4:'unwrap_failed'},
    DROP: {0x2f:'_rjem_sdallocx',0x47:'dying_next'},
}
LOCATIONS = {'first':(0x646ebc0,600,48), 'second':(0x646ec38,198,39)}
PATH = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
USERS = {0x2bf26c5:(0x2bf1e90,0x2bf2a54),0x54ce1ea:(0x54cd990,0x54ce59c),
         0x54cedfa:(0x54ce5a0,0x54cf1ac)}
EXPECTED = 'calls=426 writes=18714 empty=36 unwind=8'
BASE = Path('src/node115-base')
CARGO = ('cargo +1.95.0 build --release --offline --locked --jobs 1 --lib '
         '--manifest-path src/node115-base/Cargo.toml --target-dir')
FLAGS = (dur['FLAGS'].replace('units=256','units=2') + ' --extern books=libbooks.rlib '
         '--extern node115_base=../deps/release/libnode115_base.rlib -Ldependency=../deps/release/deps')
COMMANDS = [dur['FLAGS']+' --crate-type=rlib books.rs',
            FLAGS+' --crate-type=rlib support.rs',
            FLAGS+' --extern support=libsupport.rlib -Csave-temps --remap-path-prefix=<rust-src>='+
            PATH.decode().split('/library/')[0]+' submit.rs']


def plt(elf, addr):
    j = code(read(elf,addr,6),addr)[0]
    require(j.mnemonic=='jmp' and j.bytes[:2]==b'\xff\x25','PLT jump')
    tab = elf.get_section_by_name('.rela.plt')
    reloc, = (r for r in tab.iter_relocations() if r['r_offset']==addr+6+j.disp)
    require(reloc['r_info_type']==7 and reloc['r_addend']==0 and
            elf.get_section(tab['sh_link']).get_symbol(reloc['r_info_sym']).name=='_Unwind_Resume',
            'unwind JUMP_SLOT')
    return reloc['r_offset']


def sites(body, address, start):
    result = {}
    ins = code(body,address)
    heads = {i.address for i in ins}
    regs = []
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and 'rip' not in i.op_str:
            require(i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm in heads,
                    'branch destination')
        if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
            field, kind, dest = i.imm_offset, 4, i.operands[0].imm
        elif 'rip' in i.op_str:
            field, kind, dest = i.disp_offset, (2 if i.mnemonic=='lea' else 9), i.address+i.size+i.disp
        elif i.mnemonic=='call':
            regs.append(i.op_str)
            continue
        else:
            continue
        require(field+4==i.size and i.address+i.size+struct.unpack_from('<i',i.bytes,field)[0]==dest,
                'field geometry')
        result[i.address-address+field] = kind,dest
    require(regs==(['rbx','rbx'] if start==NEXT else []) and
            list(result)==list(ROLES[start]),'edge list')
    return result


def bind(body, start, rel):
    for off,(kind,dest) in sites(body,start,start).items():
        role = ROLES[start][off]
        if role in LOCATIONS:
            require(kind==2 and dest==LOCATIONS[role][0],'location operand')
        else:
            slot,addr,_ = EDGES[role]
            require((kind,dest)==((9,slot) if slot else (4,addr)),'call operand')
            if slot:
                require(rel.get(slot)==addr,'relative slot')


def location(elf,rel,pointer,role):
    _,line,col = LOCATIONS[role]
    value = struct.pack('<QQII',0,len(PATH),line,col)
    require(read(elf,pointer,24)==value and read(elf,rel[pointer],len(PATH))==PATH,'location')
    return value


def target(elf, fdes, rel):
    text = elf.get_section_by_name('.text')
    def extent(addr, n):
        require(fdes[addr]['end']==addr+n and text['sh_addr']<=addr and
                addr+n<=text['sh_addr']+text.data_size,'text FDE')
        data = read(elf,addr,n)
        print('FDE',hex(addr),hex(addr+n),'file',hex(next(elf.address_offsets(addr))),
              'LSDA',hex(fdes[addr]['lsda'] or 0),'sha256',sha(data))
        return data

    require([p for p in rel if rel[p]==LOOP]==[0x64e79c8],'tracker slot')
    buf = text.data()
    pos = 0
    found = []
    while (pos:=buf.find(b'\xff\x15',pos))!=-1:
        pc = text['sh_addr']+pos
        if pos+6<=len(buf) and pc+6+struct.unpack_from('<i',buf,pos+2)[0]==0x64e79c8:
            found.append(pc)
        pos += 1
    require(found==list(USERS),'tracker GOT xrefs')
    for site,(a,b) in USERS.items():
        decoded = code(extent(a,b-a),a)
        i = next(i for i in decoded if i.address==site)
        require(i.mnemonic=='call' and site+i.size+i.disp==0x64e79c8,'tracker caller')
        for op in decoded:
            if site-35<=op.address<=site+6:
                print(hex(op.address),op.bytes.hex(),op.mnemonic,op.op_str)

    destinations = {}
    for role,(slot,addr,n) in EDGES.items():
        if role=='_Unwind_Resume':
            require(plt(elf,addr)==0x64ee178,'PLT slot')
            destinations[role] = dict(plt=addr,jump_slot=0x64ee178)
        else:
            data = extent(addr,n or (fdes[addr]['end']-addr))
            destinations[role] = dict(**fdes[addr],slot=slot,sha256=sha(data))
    for role,(ptr,line,col) in LOCATIONS.items():
        require(rel[ptr]==0x43a956,'path slot')
        print(role,hex(ptr),location(elf,rel,ptr,role).hex(),PATH.decode())
    for a,n in SIZES.items():
        body = extent(a,n)
        bind(body,a,rel)
        for op in code(body,a):
            print(f'{op.address:x} {op.bytes.hex():20} {op.mnemonic} {op.op_str}'.rstrip())
    return destinations


def unwind(obj, symbol, elf, fde, rel):
    if fde['lsda'] is None:
        return dur['frames'](obj,symbol,elf,fde)
    table = obj.get_section_by_name('.rela.eh_frame')
    syms = obj.get_section(table['sh_link'])
    locs = {}
    for r in table.iter_relocations():
        s = syms.get_symbol(r['r_info_sym'])
        locs[r['r_offset']] = s.name or obj.get_section(s['st_shndx']).name
        require((r['r_info_type'],r['r_addend'])==(2,0),'unwind field')
    at, = (p-8 for p,name in locs.items() if name=='.text.'+symbol.name)
    raw = obj.get_section_by_name('.eh_frame').data()
    src = dur['frame_bytes'](raw,at)
    cie = at+4-struct.unpack_from('<I',src,4)[0]
    hdr = dur['frame_bytes'](raw,cie)
    want = read(elf,fde['cie'],len(hdr))
    pos = fde['cie']+19
    personality = pos+struct.unpack_from('<i',want,19)[0]
    require(locs[cie+19]=='DW.ref.rust_eh_personality' and personality==0x64efa28 and
            rel[personality]==0x5cad7b0 and hdr==want[:19]+bytes(4)+want[23:],'unwind CIE')
    tab = obj.get_section_by_name('.rela.data.DW.ref.rust_eh_personality')
    ptr, = tab.iter_relocations()
    require((ptr['r_offset'],ptr['r_info_type'],ptr['r_addend'])==(0,1,0) and
            obj.get_section(tab['sh_link']).get_symbol(ptr['r_info_sym']).name=='rust_eh_personality',
            'Rust personality')
    name = locs[at+17]
    require(name.startswith('.gcc_except_table.') and symbol.name.startswith(name[18:]),'LSDA name')
    lsda = obj.get_section_by_name(name).data()
    dst = read(elf,fde['fde'],4+int.from_bytes(read(elf,fde['fde'],4),'little'))
    require(src[8:12]==src[17:21]==bytes(4) and src[12:17]==dst[12:17] and
            src[21:] in (dst[21:],dst[21:]+bytes(4)) and
            read(elf,fde['lsda'],len(lsda))==lsda,'CFI and LSDA')
    return dict(cie=hdr.hex(),target_cie=want.hex(),source_fde=src.hex(),target_fde=dst.hex(),
                lsda=lsda.hex(),personality=rel[personality])


def fields(obj,sym,body,start):
    tab = obj.get_section_by_name('.rela.text.'+sym.name)
    syms = obj.get_section(tab['sh_link'])
    refs = sites(body,0,start)
    rows = []
    for r in tab.iter_relocations():
        off,kind = r['r_offset'],r['r_info_type']
        s = syms.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        role = ROLES[start][off]
        require(refs[off]==(kind,off+4) and r['r_addend']==-4 and s['st_value']==0 and
                body[off:off+4]==bytes(4),'object operand')
        if role in LOCATIONS:
            _,line,col = LOCATIONS[role]
            sec = obj.get_section(s['st_shndx'])
            require(kind==2 and sec.name.startswith('.data.rel.ro.') and
                    sec.data()==struct.pack('<QQII',0,len(PATH),line,col),'object location')
            tab2 = obj.get_section_by_name('.rela'+sec.name)
            pointer, = tab2.iter_relocations()
            path = obj.get_section(tab2['sh_link']).get_symbol(pointer['r_info_sym'])
            require((pointer['r_offset'],pointer['r_info_type'],pointer['r_addend'],path['st_value'])
                    ==(0,1,0,0) and obj.get_section(path['st_shndx']).data()[:len(PATH)]==PATH,
                    'object path')
        else:
            require(kind==(9 if EDGES[role][0] else 4) and
                    (name==role or f'{len(role)}{role}' in name or
                     (role=='drop_in_place' and 'drop_in_place$LT$submit..IntoIter' in name)),
                    'object call role')
        rows.append(dict(offset=off,width=4,kind=kind,addend=-4,symbol=name))
    require([r['offset'] for r in rows]==list(ROLES[start]),'complete relocations')
    return rows


def linked(root,parts):
    elf = ELFFile(io.BytesIO((root/'submit').read_bytes()))
    rel = slots(elf)
    syms = {s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()
            if s['st_info']['type']=='STT_FUNC' and s['st_size']}
    for start,(name,body,rows) in parts.items():
        fn = syms[name]
        a = fn['st_value']
        data = read(elf,a,fn['st_size'])
        require(compare(body,data,rows)['relocation_qualified'],'linked body')
        refs = sites(data,a,start)
        for r in rows:
            pos = r['offset']
            role = ROLES[start][pos]
            kind,dst = refs[pos]
            require(kind==r['kind'],'linked operand')
            if role in LOCATIONS:
                location(elf,rel,dst,role)
            elif role=='_Unwind_Resume':
                plt(elf,dst)
            else:
                symbol = r['symbol'].removeprefix('.text.')
                require((rel[dst] if kind==9 else dst)==syms[symbol]['st_value'],'linked destination')
                if role in ('entry','ensure','discard','insert','cooldown'):
                    j, = code(read(elf,dst,syms[symbol]['st_size']),dst)
                    require(j.mnemonic=='jmp' and j.size==6 and
                            rel[dst+6+j.disp]==syms[role]['st_value'],'linked model')


def build(root, files, elf, fdes, rel, change=None):
    root.mkdir()
    for name,path in files.items():
        shutil.copyfile(path,root/name)
    with (root/'config.rs').open('a') as out:
        out.write('\ninclude!("policy_fixture.rs");\n')
    if change:
        file,before,after,_ = change
        path = root/file
        src = path.read_text()
        require(src.count(before)==1,'mutation site')
        path.write_text(src.replace(before,after))
    toolchain = subprocess.check_output(['rustc','+1.95.0','--print','sysroot'],text=True).strip()
    src_prefix = str(Path(toolchain)/'lib/rustlib/src/rust')
    for cmd in COMMANDS:
        args = [a.replace('<rust-src>',src_prefix) for a in cmd.split()]
        subprocess.run(args,cwd=root,check=True)
    funcs = {}
    for path in sorted(root.glob('submit.submit*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        require(obj['e_type']=='ET_REL' and obj['e_machine']=='EM_X86_64','source ELF')
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type']=='STT_FUNC' and s['st_size']:
                funcs[s.name]=(obj,s)
    run = subprocess.run(['./submit'],cwd=root,env=dict(os.environ,RUST_BACKTRACE='0'),
                         text=True,capture_output=True)
    body = dur['symbol_body'](*funcs['submit'])
    ok = run.returncode==0 and run.stdout.strip()==EXPECTED and not run.stderr
    if change:
        print('control',change[0],change[1],'->',change[2],len(body),sha(body),'trials',run.returncode)
        require(ok==change[3] and (ok or (run.returncode==101 and 'assertion' in run.stderr
                                            and 'trials.rs' in run.stderr)),'control behavior')
        return body
    if not ok:
        raise ValueError('fixture result '+str(run.returncode)+' '+run.stderr[:300])
    print('clean build',root.name,run.stdout.strip())
    records,parts = {},{}
    for start,key in [(LOOP,'submit'),(NEXT,'10dying_next17h'),(DROP,'drop_in_place$LT$submit..IntoIter')]:
        (obj,sym), = (v for k,v in funcs.items() if (k==key if start==LOOP else key in k))
        raw = dur['symbol_body'](obj,sym)
        rows = fields(obj,sym,raw,start)
        node = read(elf,start,SIZES[start])
        comparison = compare(raw,node,rows)
        require(comparison['relocation_qualified'],'complete match')
        cfi = unwind(obj,sym,elf,fdes[start],rel)
        records[start] = dict(**fdes[start],target_body_sha256=sha(node),source_body_sha256=sha(raw),
                              source_length=len(raw),symbol=sym.name,relocations=rows,
                              comparison=comparison,unwind=cfi)
        parts[start] = (sym.name,raw,rows)
    require(parts[NEXT][0]==parts[LOOP][2][0]['symbol']==parts[LOOP][2][8]['symbol']==
            parts[DROP][2][1]['symbol'],'shared iterator')
    linked(root,parts)
    return records,parts


def controls(elf,rel,parts):
    for start,(_,body,rows) in parts.items():
        node = read(elf,start,len(body))
        covered = set()
        for row in rows:
            pos = row['offset']
            covered.update(range(pos,pos+4))
            role = ROLES[start][pos]
            reject('location operand' if role in LOCATIONS else 'call operand',
                   bind,flip(node,pos),start,rel)
            require(not compare(body,node,[r for r in rows if r!=row])['relocation_qualified'],
                    'missing operand')
            if role in EDGES:
                slot,addr,_ = EDGES[role]
                if slot:
                    reject('relative slot',bind,node,start,{**rel,slot:addr+1})
        reject('Unequal/empty comparison extent',compare,body[:-1],node,rows)
        for pos in range(len(body)):
            if pos not in covered:
                require(compare(flip(body,pos),node,rows)['non_relocation_difference_offsets']==[pos],
                        'corruption')
        print('controls',hex(start),len(body)-len(covered),'body flips',len(rows),
              'target displacements and missing operands, all GOT changes and truncation rejected')


def stable_record(raw):
    """Check helper identities before comparing records across checkout paths."""
    doc = json.loads(raw)
    # The four wrappers mention node115_base in their types. Cargo builds at
    # different paths give their private legacy Rust symbols different hashes.
    helpers = {0x3b1:'entry', 0x3bc:'ensure', 0x403:'insert', 0x49e:'cooldown'}
    seen = set()
    for row in doc['relocations']:
        pos = row['offset']
        if pos in helpers:
            role = helpers[pos]
            prefix = f'.text._ZN6submit{len(role)}{role}17h'
            require(pos not in seen and ROLES[LOOP][pos]==role and
                    re.fullmatch(re.escape(prefix)+r'[0-9a-f]{16}E',row['symbol']),
                    'private wrapper name')
            seen.add(pos)
            row['symbol'] = prefix+'<hash>E'
    require(seen==set(helpers),'private wrapper set')
    return json.dumps(doc,indent=2, sort_keys=True)


def verify_export(saved, replay):
    # Keep both independent object builds and all linked checks exact.
    # This only affects comparison against the archived record.
    require(stable_record(saved)==stable_record(replay),'records.json')


def check_record_controls(raw):
    for change,pattern in [(('symbol','ensure','insert'),'private wrapper name'),
                           (('kind',4,9),'records.json')]:
        doc = json.loads(raw)
        row, = (r for r in doc['relocations'] if r['offset']==0x3bc)
        key,old,new = change
        row[key] = row[key].replace(old,new) if key=='symbol' else new
        reject(pattern,verify_export,raw,json.dumps(doc, sort_keys=True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--policy',type=Path,default=POLICY,help='isolated policy packet path')
    args = parser.parse_args()
    data = dur['NODE'].read_bytes()
    require(sha(data)==dur['SHA'],'target')
    print('RE-007 #3916 reference oracle submission #115',sha(data),'base',dur['BASE'])
    print('python3 -B research/work-items/RE-007-risk-oracle-submit-115/verify.py')
    print('Python',platform.python_version(),'Capstone',capstone.__version__,
          'pyelftools',elftools.__version__)
    print(subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip())
    print(subprocess.check_output(['cargo','+1.95.0','--version'],text=True).strip())
    elf = ELFFile(io.BytesIO(data))
    fdes = {r['start']:r for r in eh_frame_records(data)[1]}
    rel = slots(elf)
    destinations = target(elf,fdes,rel)
    files = {x.name:x for x in sorted(HERE.glob('*.rs'))}
    files['books.rs']=DURATION/'books.rs'
    for name in ('margin_tiers.rs','margin_resolver.rs','margin_owned.rs'):
        files[name]=Path('src/clearinghouse/src')/name
    files['config.rs']=args.policy/'config.rs'
    files['cases.rs']=args.policy/'cases.rs'
    inputs = {k:sha(v.read_bytes()) for k,v in files.items()}
    for path in [BASE/'Cargo.toml',BASE/'Cargo.lock',BASE/'src/l1_map.rs',BASE/'src/time.rs',
                 DURATION/'verify.py']:
        inputs[str(path)]=sha(path.read_bytes())
    print(inputs)
    print(CARGO,'<scratch>/deps --quiet')
    for command in COMMANDS:
        print(command)
    print('./submit')
    with tempfile.TemporaryDirectory(dir=os.environ.get('W','work')) as tmp:
        base = Path(tmp).resolve()
        subprocess.run([*CARGO.split(),str(base/'deps'),'--quiet'],check=True)
        common = files,elf,fdes,rel
        first = build(base/'a',*common)
        require(first==build(base/'b',*common),'clean build disagreement')
        records,parts = first
        for start,(_,body,rows) in parts.items():
            print('raw object',hex(start),body.hex())
            print(records[start]['comparison'])
            for row in rows:
                print(row,'->',ROLES[start][row['offset']])
        controls(elf,rel,parts)
        body = parts[LOOP][1]
        result = records[LOOP]['comparison']
        require(result['raw_equal_bytes']==1188 and result['equal_non_relocation_bytes']==1179,
                'tracker denominator')
        for idx,change in enumerate([
            ('submit.rs','i % 10_000','i % 9_999',False),
            ('submit.rs','Quote(*now, px)','Quote(*now, px ^ 1)',False),
            ('submit.rs','cooldown(&mut o.1, who, now);','if !o.0.is_empty() { cooldown(&mut o.1, who, now); }',False),
            ('submit.rs','tier.map_or(3u8','tier.map_or(4u8',True),
            ('support.rs','31_536_000_000','31_536_003_000',False),
        ]):
            modified = build(base/('mut'+str(idx)),*common,change)
            require((modified==body)==(change[0]=='support.rs'),'unexpected control object')
    primary = records.pop(LOOP)
    result = dict(target_sha256=sha(data),reference=dur['BASE'],**primary,helpers=records,
                  inputs=inputs,callers=USERS,tracker_slot=0x64e79c8,destinations=destinations,
                  locations=LOCATIONS,fixtures=EXPECTED)
    for name,raw in [('submit.bin',body),('records.json',(json.dumps(result,indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(raw)
        if name == 'records.json':
            verify_export((HERE/name).read_bytes(),raw)
            check_record_controls(raw)
        else:
            require((HERE/name).read_bytes()==raw,name)
        print(name,sha(raw))


if __name__=='__main__':
    main()
