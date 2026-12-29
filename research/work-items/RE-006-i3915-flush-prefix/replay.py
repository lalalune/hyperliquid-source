"""RE-006 #3915 Compare the partial prefix and full pair releases in one source."""
from pathlib import Path
import sys
import argparse
sys.path.insert(0,'research/work-items/RE-006-i3915-flush-update')
from join import (sources, HERE, ROOT, NODE, io, ELFFile, check, digest, subprocess,
                  tempfile, json, frame, compare, eh_frame_records, sites, decode, struct)
HERE2=Path(__file__).resolve().parent

def build(cfg,n,tests,mode="explicit"):
    code=sources(cfg=='spot')
    side=(HERE/'side.rs').read_text(encoding="utf-8")
    check(code.count(side)==1 and code.count('std::array::from_fn(|_| duplicate(&mut it))')==2,'source')
    participant=(HERE2/'prefix.rs').read_text(encoding="utf-8")
    ctor='std::array::from_fn(|_| duplicate(&mut it))'
    if mode!='explicit':
        participant=participant.split('/// # Safety')[0]
    expr={'explicit':'pair(&mut it)','map':'[(); 2].map(|_| duplicate(&mut it))','from_fn':ctor}[mode]
    code=code.replace(side,participant).replace(ctor,expr)
    flags=['rustc','+1.95.0','--edition=2024','--cfg',cfg,'--cfg','optional']
    out={}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        d=Path(tmp)
        (d/'batch.rs').write_text(code, encoding="utf-8")
        if tests:
            host=(HERE/'paths.rs').read_text(encoding="utf-8")
            host=host[:host.index('fn buffer()')]+(HERE2/'fixtures.rs').read_text(encoding="utf-8")+host[host.index('unsafe fn duplicate'):]
            if mode!='explicit':
                host=host[:host.index('#[test]\nfn prefix_edges')]+host[host.index('unsafe fn duplicate'):]
            (d/'test.rs').write_text(code+host, encoding="utf-8")
            subprocess.run(flags+['--test','test.rs','-o','tests'],cwd=d,check=True)
            check((b'2 passed; 0 failed' if mode=='explicit' else b'1 passed; 0 failed') in subprocess.check_output(['./tests','--test-threads=1'],cwd=d),'model tests')
        subprocess.run(flags+['-Copt-level=3','-Coverflow-checks=yes','-Crelocation-model=pie',
                              '--crate-type=rlib',f'-Ccodegen-units={n}','-Csave-temps','batch.rs'],cwd=d,check=True)
        for f in d.glob('batch.batch*.o'):
            obj=ELFFile(io.BytesIO(f.read_bytes()))
            syms=obj.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                if sym['st_info']['type']!='STT_FUNC':continue
                key=sym.name
                if 'array..Guard' in key and mode!='explicit':key='release_partial'
                if 'batch..Inline$GT$' in key:key='fill'
                if 'IntoIter$LT$batch..Incoming' in key or 'alloc..vec..into_iter..IntoIter$LT$T$C$A' in key:key='iterator'
                if key not in ('release_partial','low','high','fill','iterator'):continue
                sec=obj.get_section(sym['st_shndx'])
                check(sym['st_size']==sec.data_size and sym['st_value']==0 and key not in out,key)
                if key=='release_partial':
                    out['guard_symbol']=sym.name
                rels=[]
                for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
                    s=syms.get_symbol(r['r_info_sym'])
                    rels.append([r['r_offset'],r['r_info_type'],r['r_addend'],s.name or obj.get_section(s['st_shndx']).name])
                tab=obj.get_section_by_name('.gcc_except_table.'+key)
                out[key]=(sec.data(),rels,tab.data() if tab else None)
                if key in ('release_partial','fill','iterator'):out[key+'_frame']=frame(obj,sec,syms)
    for role in ('low','high'):
        refs=[name.removeprefix('.text.') for _,kind,add,name in out[role][1]
              if (kind,add)==(4,-4) and name.removeprefix('.text.')==out['guard_symbol']]
        check(len(refs)==1,'exact guard relocation')
    return out

from join import route, reject, unwind, CASES, check_frame
from moves import transfers

def trace(code,rel,tab,cfg,n):
    ins=decode(code,0)
    _,rows=sites(tab)
    spot=cfg=='spot'
    if spot:
        zero,first,mark,second=0x3a3,0x3c0,0x3d9,0x3ea
        pad=0x6d4 if n==1 else 0x704
        offset=0x128
        want={zero:'xor r13d, r13d',mark:'mov r13d, 1',pad+16:'mov rsi, r13',
              0x3b9:'mov r15, qword ptr [rip]',first:'call r15',second:'call r15'}
    else:
        zero,first,mark,second,pad,offset=((0x480,0x4a3,0x4bb,0x4d0,0x838,0xf0) if n==1 else
                                          (0x42c,0x44c,0x464,0x476,0x819,0xb0))
        slot='qword ptr [rsp + 0x18]'
        want={zero:'mov '+slot+', 0',mark:'mov eax, 1',mark+5:'mov '+slot+', rax',
              pad+16:'mov rsi, '+slot,first-7:'mov rax, qword ptr [rip]',
              first:'call rax',second:'call qword ptr [rip]'}
    drop=pad+(19 if spot else 21)
    cp=first+(6 if spot else 2)
    want[cp]='mov edx, '+hex(296 if spot else 288)
    want[cp+5]=want[pad+8]=f'lea rdi, [rsp + {offset:#x}]'
    fields=[r for r in rel if r[-1] in ('duplicate','release_partial')]
    check(fields==[[first-4,9,-4,'duplicate']]+([] if spot else [[second+2,9,-4,'duplicate']])
          +[[drop+1,4,-4,'release_partial']],fields)
    def validate(ins):
        for pc,text in want.items():
            check(pc in ins and ins[pc].mnemonic+' '+ins[pc].op_str==text,(hex(pc),text))
        for pc in (first,second):
            route(ins,rows,pc,pad)
        check(ins[drop].mnemonic=='call' and ins[drop].size==5,'cleanup call')
    validate(ins)
    for pc in (zero,mark,cp,cp+5,pad+8,pad+16):
        changed=bytearray(code)
        changed[pc+ins[pc].size-1]^=1
        reject(validate,decode(bytes(changed),0))
    for pc in (first,second):
        changed=[[s,l,p+1 if s<=pc<s+l else p,a] for s,l,p,a in rows]
        reject(route,ins,changed,pc,pad)
    return dict(count_and_copy=[[hex(p),ins[p].bytes.hex(),text] for p,text in sorted(want.items())],
                lsda=tab.hex(),clones=[first,second],pad=pad,drop=drop,controls=8)

def main():
    args=argparse.ArgumentParser()
    args.add_argument('--write',action='store_true')
    opts=args.parse_args()
    for name,want in {
        'verify.py':'6e665fbf297bdf2e70a3b4ec388964a420fe9683cc168a756ab72f16f8717dce',
        'join.py':'22f496184b9f30b52c71700d4e05b912e5b04aa7128afad16163f583b0c2d445',
        'side.rs':'57c380e2de962343ad713ead5d27adac57081463b54ffcd64ebf748599d63111',
        'paths.rs':'f24085eefee33cc10e7411e1ab6650e485a5f81e1f539a296d02a8dce40bab33',
        'flow.rs':'8299a84adb5139f01c6d1863381624025c6bbc18ac198b866a36359c9569f340',
    }.items():
        check(digest((HERE/name).read_bytes())==want,name)
    node=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(node)==NODE,'digest')
    image=ELFFile(io.BytesIO(node))
    rela=image.get_section_by_name('.rela.dyn')
    dyn=image.get_section(rela['sh_link'])
    slots={r['r_offset']:(r['r_info_type'],dyn.get_symbol(r['r_info_sym']).name,r['r_addend'])
           for r in rela.iter_relocations() if r['r_offset'] in (0x64df508,0x64df4a0)}
    check(slots=={0x64df508:(6,'memcpy',0),0x64df4a0:(8,'',0x635de30)},'node slots')
    print('node dynamic references',sorted((hex(k),v) for k,v in slots.items()))
    fdes={r['start']:r for r in eh_frame_records(node)[1]}
    def read(a,n):
        p,=image.address_offsets(a,n)
        return node[p:p+n]
    sibling=HERE.parent/'RE-006-i3915-book-event-release'
    log=subprocess.check_output([sys.executable,'-B',str(sibling/'prefix.py')])
    check(log==(sibling/'prefix.log').read_bytes(),'target routes')
    print('target route replay',digest(log))
    blob=bytearray()
    rows=[]
    print('RE-006 #3915',NODE)
    for cfg,va in [('perp',[0x5945b10,0x594c310,0x5b10200]),('spot',[0x5947070,0x594d4d0,0x5b12af0])]:
        targets=dict(zip(['fill','iterator','release_partial'],va))
        targets.update({name.split('_')[1]:a for name,a,*rest in CASES if name.startswith(cfg)})
        for mode,n in (('explicit',1),('explicit',16),('map',16),('from_fn',16)):
            obj=build(cfg,n,True,mode)
            check(obj==build(cfg,n,True,mode),'repeat')
            print(cfg,mode,n,'CGU, two matching builds and host tests')
            for role,a in targets.items():
                row=fdes[a]
                original=read(a,row['end']-a)
                item=compare(a,original,obj[role],len(blob),role in ('fill','iterator','release_partial'))
                blob.extend(obj[role][0])
                item.update(cgu=n,venue=cfg,role=role,fde=row,constructor=mode)
                if role=='release_partial':
                    item['symbol']=obj['guard_symbol']
                    expected=105 if n==1 else (140 if mode=='from_fn' else 153)
                    check(item['size']==expected,'guard extent')
                    if expected==153:
                        check(item['rela']==[[43,9,-4,'_rjem_sdallocx']], 'allocator reference')
                if role in ('low','high'):
                    raw,rel,tab=obj[role]
                    item['lsda']=tab.hex()
                    if mode=='explicit':
                        item['trace']=trace(raw,rel,tab,cfg,n)
                    if mode=='map':
                        target=transfers(original,a,read(row['lsda'],256),cfg=='spot',read=read)
                        rebuilt=transfers(raw,0,tab,cfg=='spot',rel)
                        item['moves']=dict(node=target,rust=rebuilt)
                        print(hex(a),'copy slots',target['paths'],rebuilt['paths'])
                elif item['size']==len(original):
                    parts=obj[role+'_frame']
                    if role=='iterator' and len(parts[1])==88:
                        reject(check_frame,parts,row,read)
                        cie,fde,lsda=parts
                        check(len(fde)==88 and fde[:4]==struct.pack('<I',84)
                              and fde[-4:]==bytes(4),'extra CFI nops')
                        shorter=struct.pack('<I',80)+fde[4:-4]
                        cc,ff=check_frame((cie,shorter,lsda),row,read)
                        print('iterator frame gap 88 vs 84; length and four trailing CFI nops')
                        item['frame_gap']=dict(cie=cie.hex(),fde=fde.hex(),lsda=lsda.hex(),
                                               shorter_placed=ff.hex(),placed_cie=cc.hex())
                    else:
                        item['frame']=unwind(parts,row,read)
                rows.append(item)
    for name,raw in [('bodies.bin',blob),('records.json',(json.dumps(dict(node=NODE,rows=rows),separators=(',',':'))+'\n').encode())]:
        p=HERE2/name
        if opts.write:p.write_bytes(raw)
        check(p.read_bytes()==raw,name)
    check(len(rows)==40 and len(blob)==40408,'body totals')
    print(len(rows),'comparisons',len(blob),'Rust bytes',152,'route, prefix and copy controls')
if __name__=='__main__':
    main()
