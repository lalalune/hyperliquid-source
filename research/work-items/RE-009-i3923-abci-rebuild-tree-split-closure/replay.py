"""Offline complete compiler-body/data comparison; never executes the captured ELF."""
from pathlib import Path
import hashlib, io, json, os, struct, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROLES = {0x4ca3ca0: ('9split_off17h', 2267), 0x4ca3140: ('8do_merge17h', 946), 0x4c90040: ('15bulk_steal_left17h', 827)}
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    print('+', ' '.join(map(str,args)), flush=True)
    subprocess.run(args, cwd=ROOT, check=True, env={**os.environ, 'CARGO_BUILD_JOBS':'2'})
def check(ok, message):
    if not ok: raise AssertionError(message)
def rejected(fn):
    try: fn()
    except AssertionError: return True
    raise AssertionError('corruption accepted')

def main():
    os.chdir(ROOT)
    (ROOT/'work').mkdir(exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix='abci-split-closure-',dir=ROOT/'work'))
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(sha(data)==DIGEST,'target digest')
    secs=sections(data); _,frames=eh_frame_records(data,secs)
    fdes={f['start']:f['end'] for f in frames}
    def read(a,n):
        hits=[s for s in secs if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
        check(len(hits)==1,'mapped range');s=hits[0];o=s['offset']+a-s['address'];return data[o:o+n]
    elf=ELFFile(io.BytesIO(data));dyn={}
    for s in elf.iter_sections():
        if s['sh_type']=='SHT_RELA':
            sy=elf.get_section(s['sh_link'])
            for r in s.iter_relocations():
                dyn[r['r_offset']]={'type':r['r_info_type'],'addend':r['r_addend'],'symbol':sy.get_symbol(r['r_info_sym']).name if r['r_info_sym'] else ''}
    flags=['rustc','+1.95.0','--edition=2024','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=2','-Clto=thin','--emit=obj']
    builds=[]
    for name in ['a','b']:
        folder=out/name;folder.mkdir()
        run([*flags,'--out-dir',folder,HERE/'probe.rs'])
        objs=[ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(folder.glob('*.o'))]
        found={}
        for a,(token,size) in ROLES.items():
            hits=[]
            for obj in objs:
                for sym in obj.get_section_by_name('.symtab').iter_symbols():
                    if token in sym.name and sym['st_size']==size:
                        check(sym['st_value']==0,'function start')
                        hits.append((obj,sym['st_shndx']))
            check(len(hits)==1,('unique complete helper',hex(a),len(hits)))
            found[a]=hits[0]
        builds.append(found)
    def rels(obj,idx):
        result=[]
        for s in obj.iter_sections():
            if s['sh_type']=='SHT_RELA' and s['sh_info']==idx:
                sy=obj.get_section(s['sh_link'])
                for r in s.iter_relocations(): result.append((r,sy.get_symbol(r['r_info_sym'])))
        return sorted(result,key=lambda x:x[0]['r_offset'])
    def source_name(obj,sym):
        return sym.name or obj.get_section(sym['st_shndx']).name
    # Exact named GOT bindings, separately checked against the ELF relocation table.
    slots={'malloc':(0x64df480,0x6355830),'sdallocx':(0x64df4a0,0x635de30),
           'memcpy':(0x64df508,'memcpy'),'memmove':(0x64df568,'memmove'),
           'panic':(0x64df730,0x1680e60),'alloc_error':(0x64df490,0x141e251)}
    def constant(obj,idx,offset,address,reader=read,relocations=dyn):
        section=obj.get_section(idx);raw=section.data()[offset:];rr=rels(obj,idx)
        if not rr:
            check(reader(address,len(raw))==raw,('constant bytes',hex(address)))
            return {'address':hex(address),'length':len(raw),'sha256':sha(raw),'text':raw.decode()}
        check(len(rr)==1 and rr[0][0]['r_offset']==0 and rr[0][0]['r_info_type']==1 and offset==0 and len(raw)==24,'Location shape')
        r,s=rr[0];path=obj.get_section(s['st_shndx']).data()[s['st_value']+r['r_addend']:]
        native=reader(address,24);ptr=relocations[address]['addend']
        check(native[8:]==raw[8:],'Location length/line/column')
        n,line,col=struct.unpack_from('<QII',raw,8)
        check(len(path)>=n and reader(ptr,n)==path[:n],'Location filename');path=path[:n]
        check(relocations[address]=={'type':8,'addend':ptr,'symbol':''},'Location RELATIVE pointer')
        return {'address':hex(address),'filename_address':hex(ptr),'filename':path.decode(),'line':line,'column':col,'length':n}
    records=[];texts=[];compiler=bytearray();cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
    for a,(token,size) in ROLES.items():
        check(fdes.get(a)==a+size,'complete FDE')
        obj,idx=builds[0][a];obj2,idx2=builds[1][a]
        raw=obj.get_section(idx).data();native=read(a,size)
        check(len(raw)==size and raw==obj2.get_section(idx2).data(),'two build bytes')
        rr=rels(obj,idx);rr2=rels(obj2,idx2)
        check([(r.entry,source_name(obj,s)) for r,s in rr]==[(r.entry,source_name(obj2,s)) for r,s in rr2],'two build relocations')
        mask=set();fields=[]
        for r,sym in rr:
            o=r['r_offset'];kind=r['r_info_type'];check(kind in (2,4,9) and r['r_addend']==-4,'relocation kind')
            mask.update(range(o,o+4));dest=a+o+4+struct.unpack_from('<i',native,o)[0]
            name=source_name(obj,sym)
            field={'offset':o,'width':4,'kind':kind,'destination':hex(dest)}
            if kind==4:
                matches=[v for v,(tok,_) in ROLES.items() if tok in name]
                check(matches==[dest],'direct helper identity')
                field['role']=ROLES[dest][0]
            elif kind==2:
                check(isinstance(sym['st_shndx'],int),'local data')
                field['data']=constant(obj,sym['st_shndx'],sym['st_value'],dest)
                d=field['data']; controls_data=[]
                points=[dest] if 'text' in d else [dest+8,dest+16,dest+20,int(d['filename_address'],16)]
                for point in points:
                    def changed_read(va,n):
                        v=bytearray(read(va,n))
                        if va<=point<va+n:v[point-va]^=1
                        return bytes(v)
                    rejected(lambda:constant(obj,sym['st_shndx'],sym['st_value'],dest,changed_read))
                    controls_data.append(hex(point))
                if 'filename_address' in d:
                    changed=dict(dyn);changed[dest]={**dyn[dest],'addend':dyn[dest]['addend']+1}
                    rejected(lambda:constant(obj,sym['st_shndx'],sym['st_value'],dest,read,changed))
                    controls_data.append('RELATIVE addend +1')
                field['data_controls_rejected']=controls_data
            else:
                role='alloc_error' if 'handle_alloc_error' in name else 'panic' if 'panicking5panic' in name else name
                check(role in slots,('unknown GOT role',name))
                slot,binding=slots[role];check(dest==slot,('GOT slot',role));record=dyn[slot]
                if isinstance(binding,str):check(record['symbol']==binding and record['type']==6,'dynamic symbol')
                else:check(record['type']==8 and record['addend']==binding,('internal GOT destination',role,record))
                field.update(role=role,elf_relocation=record)
            fields.append(field)
        def equal(x):check(len(x)==len(native) and all(x[i]==native[i] for i in range(size) if i not in mask),'unmasked comparison')
        equal(raw)
        controls=0
        for o in [i for i in range(size) if i not in mask]:
            changed=bytearray(raw);changed[o]^=1;rejected(lambda:equal(changed));controls+=1
        rejected(lambda:equal(raw+b'\0'))
        for f in fields:
            o=f['offset'];changed=bytearray(native);changed[o]^=1
            rejected(lambda:check(a+o+4+struct.unpack_from('<i',changed,o)[0]==int(f['destination'],16),'destination readback'))
        inst=list(cs.disasm(native,a));check(sum(i.size for i in inst)==size,'full decode')
        starts={i.address for i in inst}
        for i in inst:
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                dst=int(i.op_str,16);check(dst in starts,'internal CFG destination')
        texts.append('\n'.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in inst))
        (out/(hex(a)+'.bin')).write_bytes(raw)
        records.append({'source_offset':len(compiler),'start':hex(a),'end':hex(a+size),'role':token,'bytes':size,'source_sha256':sha(raw),'target_sha256':sha(native),'raw_equal_bytes':sum(x==y for x,y in zip(raw,native)),'unmasked_equal_bytes':size-len(mask),'fields':fields,'opcode_controls_rejected':controls,'operand_controls_rejected':len(fields),'source_symbol':next(s.name for s in obj.get_section_by_name('.symtab').iter_symbols() if s['st_shndx']==idx and s['st_size']==size)})
        compiler.extend(raw)
    (out/'compiler.bin').write_bytes(compiler)
    if (HERE/'compiler.bin').exists():check((HERE/'compiler.bin').read_bytes()==compiler,'saved compiler bodies')
    # Direct owner edge, not an inferred catalogue association.
    call=read(0x4de4ab7,5);check(call[0]==0xe8 and 0x4de4abc+struct.unpack_from('<i',call,1)[0]==0x4ca3ca0,'history caller')
    check(fdes[0x4de4a60]==0x4de509a,'owner FDE')
    report={'target_sha256':DIGEST,'caller':{'fde':['0x4de4a60','0x4de509a'],'site':'0x4de4ab7','bytes':call.hex(),'callee':'0x4ca3ca0'},'records':records}
    # Earlier peer placement left five operands unresolved in this exact split body.
    prior_path=ROOT/'research/work-items/RE-002-i3929-sysroot-peer-relocations/comparison.json'
    prior=json.loads(prior_path.read_text(encoding="utf-8"))
    def rows(x):
        if isinstance(x,dict):
            if x.get('id')=='node115-rust-vendor-w8-rust-alloc-4ca3ca0': yield x
            else:
                for v in x.values(): yield from rows(v)
        elif isinstance(x,list):
            for v in x: yield from rows(v)
    old,=rows(prior)
    current=records[0]['fields']
    check(len(old['destinations'])==len(current),'prior operand alignment')
    gaps=[]
    for before,after in zip(old['destinations'],current):
        if before!=int(after['destination'],16):
            rejected(lambda:check(before==int(after['destination'],16),'old peer binding'))
            gaps.append({'offset':after['offset'],'prior_destination':hex(before),'verified_destination':after['destination']})
    check([g['offset'] for g in gaps]==[856,1210,2159,2166,2234],'five prior unresolved operands')
    report['prior_peer_binding_gaps']=gaps
    report['provenance']={'probe_sha256':sha((HERE/'probe.rs').read_bytes()),'allocator_sha256':sha((HERE/'../RE-009-node115-abci-history-split-off/probe/alloc.rs').read_bytes()),'rustc':subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True).strip(),'flags':flags[2:]}
    rendered=json.dumps(report,indent=2)+'\n';(out/'comparison.json').write_text(rendered, encoding="utf-8")
    text='\n\n'.join(texts)+'\n';(out/'target.txt').write_text(text, encoding="utf-8")
    if (HERE/'comparison.json').exists():check(json.loads((HERE/'comparison.json').read_text(encoding="utf-8"))==report,'saved report')
    if (HERE/'target.txt').exists():check((HERE/'target.txt').read_text(encoding="utf-8")==text,'saved disassembly')
    lines=text.splitlines();points=[0x4ca3ca0+g['offset'] for g in gaps];selected=[]
    for i,line in enumerate(lines):
        if line and any(int(line.split()[0],16)<=p<int(line.split()[0],16)+15 for p in points):
            selected.extend(lines[max(0,i-1):i+2])
    edges='ELF virtual addresses; selected instructions around the five resolved relocation fields.\n'+'\n'.join(dict.fromkeys(selected))+'\n'
    check((HERE/'original-edges.txt').read_text(encoding="utf-8")==edges,'saved focused disassembly')
    run(['rustc','+1.95.0','--edition=2024','--test','-Copt-level=2',HERE/'probe.rs','-o',out/'cases'])
    run([out/'cases','--nocapture'])
    print('PASS: three complete compiler bodies, all relocation destinations and Location contents checked; no captured execution.')
    print('OUTPUT',out)
if __name__=='__main__':main()
