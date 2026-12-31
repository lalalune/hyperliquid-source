"""RE-008 #3926. Only the scratch-built Rust fixture runner executes natively."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import tempfile
import capstone
from elftools.elf.elffile import ELFFile
import oracle
from oracle import WALK, RING, INSERT, DROP, check

BASE = '08e782023b18634e8586235b0457bd5b641c9e5c'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
P = Path('research/work-items/RE-008-node115-i3926-step2-b')
W = Path('work/i3926-step2-b')
NODE = Path('artifacts/node/115/hl-node')
RC = os.environ.get('RUSTC', str(Path.home()/'.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc'))
FLAGS = ['--edition=2024','-O','-Coverflow-checks=yes','-Crelocation-model=pie']
OBJECT = ['--emit=obj','--crate-type=cdylib','-Clto=thin','--crate-name=walk','-Ccodegen-units=16']
BODIES = {WALK:('4walk4walk',1519),RING:('binary_search_by',477),
          INSERT:('insert_recursing',2499),DROP:('4drop17',849)}
INPUTS = {
    'src/node115-base/src/l1_map.rs':'92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2',
    'research/work-items/RE-008-i3926-block-unwind/probe.rs':'60fc8657cd4f7e19869878260a89b46e143eef80448ee02946eea9f9d9ac0cc2',
    'research/work-items/RE-008-i3928-staking-snapshot-step-115/probe.rs':'254bd49ba0db846f400739869fe58a30187b0d49a24d9433e0bc7517655c8d1b',
}
GOT = {'memcmp':0x64dfb50,'memcpy':0x64df508,'memmove':0x64df568,
       '_rjem_malloc':0x64df480,'_rjem_sdallocx':0x64df4a0,'handle_alloc_error':0x64df490,
       'panic_in_cleanup':0x64df4c0,'Once4call':0x64df9f0,'slice_index_fail':0x64df570,
       'unwrap_failed':0x64df830,'panicking5panic':0x64df730}
# In PC32 relocation order. Base of static, not its +24 state word.
PC = {WALK:[0x64f01c0]*3+[0x63fe250,0x63fe278], RING:[], DROP:[0x642fba8],
      INSERT:[0x641fb60,0x641fb78,0x5cd7d1,0x641fb90,0x5cd7a9,0x641fb48,0x641fb60,
              0x641faa0,0x641fb00,0x5cd71b,0x641fad0,0x4585c0,0x641fae8]}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def original(f):
    data = Path(f).read_bytes() if Path(f).is_file() else b''
    if sha(data) != INPUTS[f]:
        data = sp.check_output(['git','show',BASE+':'+f])
    check(sha(data)==INPUTS[f], f)
    return data.decode()

def prepare(d):
    base, block, alloc = map(original,INPUTS)
    mark = '    pub fn get(&self, key:'
    check(base.count(mark)==1,'map method')
    (d/'map.rs').write_text(base.replace(mark,'#[inline(always)]\n'+mark))
    ts = block[block.index('use std::collections'):block.index('#[inline(never)]',block.index('pub struct Block('))]
    (d/'types.rs').write_text(ts.replace('Signature','Opaque72'))
    start = alloc.index('pub mod jem {')
    (d/'alloc_shim.rs').write_text(alloc[start:alloc.index('\n}',start)+3])
    for f in ('walk.rs','cases.rs'):
        (d/f).write_bytes((P/f).read_bytes())
    return {f.name:sha(f.read_bytes()) for f in sorted(d.glob('*.rs'))}

def compile_into(d, options):
    d.mkdir()
    inputs = prepare(d)
    sp.run([RC,*FLAGS,*options,'walk.rs'],check=True,cwd=d)
    objects = {f.name:f.read_bytes() for f in sorted(d.glob('*.o'))}
    return inputs,objects

def functions(objects):
    found = {}
    for path, blob in objects.items():
        elf = ELFFile(io.BytesIO(blob))
        tab = elf.get_section_by_name('.symtab')
        for s in tab.iter_symbols():
            if s['st_info']['type']!='STT_FUNC':
                continue
            for va,(needle,_) in BODIES.items():
                if needle not in s.name:
                    continue
                text = elf.get_section(s['st_shndx'])
                check(va not in found and s['st_value']==0 and text.data_size==s['st_size'],s.name)
                relocs = []
                for r in elf.get_section_by_name('.rela'+text.name).iter_relocations():
                    sym = tab.get_symbol(r['r_info_sym'])
                    name = sym.name or elf.get_section(sym['st_shndx']).name
                    check(sym['st_value']==0, name)
                    relocs.append((r['r_offset'],r['r_info_type'],r['r_addend'],name))
                found[va] = (path,s.name,text.data(),relocs)
    check(found.keys()==BODIES.keys(),'missing compiler input')
    return found

def place(va,compiled):
    path, symbol, body, rels = compiled[va]
    by_name = {f[1]:addr for addr,f in compiled.items()}
    by_name['_Unwind_Resume']=0x63f0a50
    data, fields, table = bytearray(body),set(),[]
    pc = iter(PC[va])
    for at,kind,add,name in rels:
        if kind==4:
            dest = by_name[name]
        elif kind==9:
            dest, = [v for k,v in GOT.items() if k in name]
        else:
            check(kind==2,'RELA type')
            dest=next(pc)
        check((add==-4 or (dest==0x64f01c0 and add==20)) and
              (dest!=0x64f01c0 or 'ARGUMENTS' in name),'RELA addend')
        check(not fields.intersection(range(at,at+4)) and data[at:at+4]==bytes(4),'RELA field')
        fields.update(range(at,at+4))
        struct.pack_into('<i',data,at,dest+add-va-at)
        table.append([at,kind,add,name,hex(dest)])
    check(next(pc,None) is None,'PC32 count')
    return bytes(data),fields,table

def decode(body, start):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail=True
    rows = list(md.disasm(body,start))
    check(b''.join(bytes(i.bytes) for i in rows)==body,'decode')
    return rows

def operands(body,va):
    out=[]
    for i in decode(body,va):
        for op in i.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
                out.append([hex(i.address),i.bytes.hex(),hex(i.address+i.size+op.mem.disp)])
            elif i.mnemonic=='call' and op.type==capstone.x86.X86_OP_IMM:
                out.append([hex(i.address),i.bytes.hex(),hex(op.imm)])
    return out

def capture(blob):
    check(sha(blob)==SHA, 'node SHA-256')
    elf = ELFFile(io.BytesIO(blob))
    def read(sec,va,n):
        s = elf.get_section_by_name(sec)
        i = va-s['sh_addr']
        check(0<=i<=s.data_size-n,sec)
        off = s['sh_offset']+i
        return blob[off:off+n]
    h = elf.get_section_by_name('.eh_frame_hdr')
    base = h['sh_addr']
    header = h.data()
    enc,delta,count = struct.unpack_from('<4siI',header)
    check(enc==bytes.fromhex('011b033b') and len(header)==12+8*count and
          base+4+delta==elf.get_section_by_name('.eh_frame')['sh_addr'],'FDE header')
    callers = {0x2e07a00:0x2e0808b,0x2e13ea0:0x2e1439e,0x2e1da10:0x2e1e156}
    ranges = {**{v:size for v,(_,size) in BODIES.items()},
              0x2e07a00:3397,0x2e13ea0:5417,0x2e1da10:7468}
    fdes,code = {},{}
    for i,(x,y) in enumerate(struct.iter_unpack('<ii',header[12:])):
        addr,at = base+x,base+y
        if addr not in ranges:
            continue
        size,back,pc,n=struct.unpack('<IIiI',read('.eh_frame',at,16))
        check(addr not in fdes and at+8+pc==addr and n==ranges[addr],'FDE range')
        body=read('.text',addr,n)
        row=dict(index=i,fde=hex(at),cie=hex(at+4-back),end=hex(addr+n),
                 raw_fde=read('.eh_frame',at,size+4).hex(),text_sha256=sha(body))
        fdes[addr]=row
        if addr in BODIES:
            code[addr]=body
        else:
            site=callers[addr]
            ins=decode(body,addr)
            hit,=[j for j,op in enumerate(ins) if op.address==site]
            check(ins[hit].bytes==b'\xe8'+struct.pack('<i', WALK-site-5),'xref')
            row['call_context']=[[hex(op.address),op.bytes.hex(),op.mnemonic,op.op_str]
                                 for op in ins[hit-4:hit+6]]
    check(fdes.keys()==ranges.keys(),'missing FDE')
    slots = {}
    dyn = elf.get_section_by_name('.dynsym')
    for at,info,add in struct.iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()):
        if at not in GOT.values() and at not in (0x64f01c0,0x63fe278):
            continue
        name=dyn.get_symbol(info>>32).name
        kind=info&0xffffffff
        check(at not in slots and kind in [6,8],'dynamic slot')
        slots[at]=[kind,name,hex(add)]
    for name,addr in GOT.items():
        if name in ['memcmp','memcpy','memmove']:
            check(slots[addr]==[6,name,'0x0'],'import '+name)
        else:
            check(slots[addr][0]==8,name)
    for addr,dest in [(0x64df480,0x6355830),(0x64df4a0,0x635de30),(0x64df9f0,0x5c87d50),
                      (0x64f01c0,0x1568de0),(0x63fe278,0x44e31f)]:
        check(slots[addr]==[8,'',hex(dest)],hex(addr))
    check(read('.data',0x64f01d8,4)==struct.pack('<I',3),'initial Once state')
    return ({v:code[v] for v in BODIES},
            dict(fdes={hex(v):r for v,r in fdes.items()},
                 dynamic={hex(v):r for v,r in slots.items()}))

def changed(first,second):
    check(len(first)==len(second),'unaligned comparison')
    return [i for i,(a,b) in enumerate(zip(first,second)) if a!=b]

def measurement(compiled,target):
    rows,placed={},{}
    for va,b in target.items():
        name,sym,raw,rels=compiled[va]
        linked,fields,rela=place(va,compiled)
        placed[va]=linked
        first,second=operands(b,va),operands(linked,va)
        check([r[2] for r in first]==[r[2] for r in second]==
              [hex(int(d,16)+a+4) for _,_,a,_,d in rela], 'endpoint sequence')
        row=dict(object=name,symbol=sym,source_length=len(raw),target_length=len(b),
                 source=raw.hex(),placed=linked.hex(),target=b.hex(),
                 source_sha256=sha(raw),placed_sha256=sha(linked),target_sha256=sha(b),
                 rela=rela,target_refs=first,placed_refs=second)
        if va==WALK:
            check(len(raw)==1517 and raw!=b and linked!=b,'walk extent')
            row.update(status='unmatched-extent',aligned_byte_comparison=None)
        else:
            rawdiff=changed(raw,b)
            diffs=changed(linked,b)
            check(set(rawdiff)-fields==set(diffs),'unresolved relocation')
            row.update(raw_differences=rawdiff,placed_differences=diffs,
                       raw_equal_bytes=len(b)-len(rawdiff),placed_equal_bytes=len(b)-len(diffs),
                       fields_bytes=len(fields))
            if diffs:
                check(va==DROP,'unmatched helper')
                pairs=[]
                left,right=decode(b,va),decode(linked,va)
                check(len(left)==len(right),'drop instruction count')
                for j,(a,c) in enumerate(zip(left,right)):
                    if a.bytes==c.bytes:
                        continue
                    if pairs and j==pairs[-1][0]+1:
                        continue
                    check(a.address==c.address and a.bytes==right[j+1].bytes and
                          c.bytes==left[j+1].bytes and (a.mnemonic,a.op_str,c.mnemonic,c.op_str)
                          ==('mov','rdi, rbx','mov','eax, 0'),'different drop operations')
                    pairs.append([j,hex(a.address),a.bytes.hex(),c.bytes.hex()])
                check(len(pairs)==2,'swaps')
                for ops in (left,right):
                    for i in ops:
                        if i.mnemonic.startswith('j') and i.operands[0].type==capstone.x86.X86_OP_IMM:
                            check(all(not (int(addr,16)<i.operands[0].imm<int(addr,16)+8)
                                      for _,addr,_,_ in pairs),'jump enters move pair')
                row.update(status='unmatched',reversed_moves=pairs)
            else:
                row['status']='relocation-qualified'
                for pos in range(len(b)):
                    mutant=bytearray(linked)
                    mutant[pos]^=1
                    check(mutant!=b,'placed mutation')
                row['low_bit_controls']=len(b)
        rows[hex(va)]=row
        print(hex(va),row['status'],len(raw),len(b),len(rels),
              row.get('raw_equal_bytes'),row.get('placed_equal_bytes'))
    return rows,placed

def rust_case(binary, case):
    output=sp.check_output([binary,*map(str,case)],text=True)
    result,events=output.splitlines()
    tag,keys=result.split(' ',1)
    return dict(tag=int(tag),keys=json.loads(keys),events=events.split())

def align_jumps(target,placed):
    # Pair conditional branches by order only after checking every mnemonic
    # and the next control transfer at both the target and fallthrough.
    def edges(body):
        rows = decode(body,WALK)
        by_va = {r.address:i for i,r in enumerate(rows)}
        transfers = [i for i,r in enumerate(rows) if r.mnemonic.startswith("j")
                     or r.mnemonic in ("call","ret","ud2")]
        def next_edge(i):
            return next(n for n,k in enumerate(transfers) if k>=i)
        refs=[]
        for i in transfers:
            r=rows[i]
            if r.mnemonic.startswith("j"):
                refs.append([r.address,r.mnemonic,next_edge(by_va[r.operands[0].imm]),
                             None if r.mnemonic=="jmp" else next_edge(i+1)])
            else:
                refs.append([r.address,r.mnemonic])
        return refs
    a,b=edges(target),edges(placed)
    check([r[1:] for r in a]==[r[1:] for r in b],'control transfer graph')
    return [[hex(x[0]),hex(y[0]),*x[1:]] for x,y in zip(a,b)]

def compare_cases(target,placed,exe,jumps):
    results=[]
    index = [{int(row[side],16):n for n,row in enumerate(jumps)} for side in (0,1)]
    coverage={}
    for case in oracle.cases():
        a=oracle.run(target,case)
        b=oracle.run(placed,case)
        rust=rust_case(exe,case)
        for side,r in enumerate((a,b)):
            seq=bytes(2*index[side][addr]+bit for addr,bit in r.pop('decisions'))
            r['jump_sha256']=sha(seq)
            r['branches']={index[side][addr]:pair for addr,pair in r['branches'].items()}
        for num,pair in a['branches'].items():
            bins=coverage.setdefault(num,[0,0])
            for i in (0,1):
                bins[i]+=pair[i]
        check(all(a[k]==b[k] for k in a if k!='steps'),('object trace',case,a,b))
        check(all(a[k]==rust[k] for k in rust),('Rust',case,a,rust))
        results.append(dict(input=case,observed=a,compiled_steps=b['steps'],rust=rust))
    print('target / placed objects / native Rust:',len(results),'cases',
          sum(r['observed']['tag']==1 for r in results),'expected rejections')
    print(len(coverage),'conditional sites reached,',sum(all(pair) for pair in coverage.values()),'both ways')
    return results,coverage

def forced_edges(target,placed,jumps,coverage):
    """Check otherwise unobserved boundary edges independently of valid-case totals."""
    probes={}
    for mode in ('index','oom'):
        trials=[]
        for side,code in enumerate((target,placed)):
            index={int(row[side],16):n for n,row in enumerate(jumps)}
            trial=oracle.run(code,(0,0,1,0),boundary=mode)
            trials.append([(index[addr],bit) for addr,bit in trial.pop('decisions')])
            if mode=='index':
                check((trial['tag'],trial['keys'],trial['events'])==(1,[12],['once']),'index guard')
            else:
                check(trial['stop']=='allocation failure','expected abort edge')
            probes.setdefault(mode,[]).append(dict(observation=trial,decisions=trials[-1]))
        check(trials[0]==trials[1],'forced decisions')
    remaining={(n,b) for n,bins in coverage.items() for b in (0,1) if not bins[b]}
    check({jumps[n][0] for n,b in remaining}=={'0x2e20d2f','0x2e20de1'} and
          remaining.issubset({x for r in probes.values() for x in r[0]['decisions']}),'remaining branches')
    print('separate forced edges: ring Ok(len), first set allocation returns null')
    return probes

def controls(target,results,d):
    # The false condition, link, or branch must produce an observable difference.
    rows=[]
    for case,at,old,new,src,edit in [
        ((0,0,0,5),0x2e20d98,0x86,0x82,'r.saturating_add(1)','r.wrapping_add(1)'),
        ((1,2,11,0),0x2e20ff6,0x44,0x45,'p.1.as_ref().unwrap_or(&p.0.0)','&p.0.0'),
        ((0,1,96,1),0x2e21038,0x75,0x74,'LazyLock::force(&ARGUMENTS);',''),
        ((1,0,11,2),0x2e21012,0x75,0x74,'if round == store.committed','if round < store.committed')]:
        check(target[WALK][at-WALK]==old,'control opcode')
        base,=[r['rust'] for r in results if r['input']==case]
        observed=oracle.run(target,case,{at:new})
        observed.pop('decisions')
        check(any(observed[k]!=base[k] for k in base),'unchanged target control')
        source=(P/'walk.rs').read_text()
        check(source.count(src)==1,src)
        (d/'mutant.rs').write_text(source.replace(src,edit))
        sp.run([RC,*FLAGS,*NATIVE,'-Aunused','mutant.rs','-o','mutant'],cwd=d,check=True)
        got=rust_case(d/'mutant',case)
        check(base!=got,'unchanged source control')
        rows.append(dict(case=case,address=hex(at),before=old,after=new,
                         target_mutation=observed,rust_change=[src,edit],rust_mutation=got))
        print('control',case,hex(at),'target and Rust mutations rejected')
    return rows

NATIVE = ['--cfg','replay','-Ccodegen-units=1']

def main():
    W.mkdir(parents=True,exist_ok=True)
    os.environ['TMPDIR']=str(W.resolve())
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    compiler=sp.check_output([RC,'-vV'],text=True)
    check('59807616e1fa2540724bfbac14d7976d7e4a3860' in compiler and
          'host: x86_64-unknown-linux-gnu' in compiler, 'compiler')
    print(P.name,'#3926',BASE,SHA)
    print(compiler.strip())
    print('object rustc',*FLAGS,*OBJECT,'walk.rs')
    print('native rustc',*FLAGS,*NATIVE,'walk.rs -o replay')
    target,capture_records=capture(NODE.read_bytes())
    with tempfile.TemporaryDirectory(dir=W) as tmp:
        root=Path(tmp)
        inp,first=compile_into(root/'a',OBJECT)
        check((inp,first)==compile_into(root/'b',OBJECT),'two clean object builds')
        print('two clean serial builds identical:',len(first),'objects')
        compiled=functions(first)
        records,placed=measurement(compiled,target)
        # Keep the same source with fewer CGUs as an independent extent control.
        old_inputs,old=compile_into(root/'four',OBJECT[:-1]+['-Ccodegen-units=4'])
        check(old_inputs==inp,'same source')
        file,sym,raw,rels=functions(old)[WALK]
        check(len(raw)==1005,'four CGU control')
        baseline=dict(object=file,symbol=sym,object_sha256=sha(old[file]),
                      bytes=raw.hex(),length=len(raw),sha256=sha(raw),relocations=rels)
        print('four-unit walk',len(raw),'bytes, unmatched')
        d=root/'a'
        sp.run([RC,*FLAGS,*NATIVE,'walk.rs','-o','replay'],cwd=d,check=True)
        jumps=align_jumps(target[WALK],placed[WALK])
        results,coverage=compare_cases(target,placed,d/'replay',jumps)
        probes=forced_edges(target,placed,jumps,coverage)
        negatives=controls(target,results,d)
        report=dict(issue=3926,base=BASE,node115=SHA,inputs=INPUTS,
                    compiler=compiler,source_hashes=inp,
                    object_hashes={p:sha(b) for p,b in first.items()},capture=capture_records,
                    comparison=records,baseline=baseline,controls=negatives,forced=probes,transfers=jumps,branch_counts=coverage)
        body=compiled[WALK][2]
        def encode(obj):
            return (json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()
        blobs={'records.json':encode(report),'walk.hex':(body.hex()+'\n').encode(),
               'cases.jsonl':b''.join((json.dumps(r,separators=(',',':'), sort_keys=True)+'\n').encode() for r in results)}
        candidate=dict(id='node115-consensus-ancestor-walk-2e20b00',
            label='Consensus pending ancestor walk and transaction set (0x2e20b00)',
            target='node115',component='consensus',comparison_mode='extent-mismatch',
            start=WALK,end=WALK+len(target[WALK]),target_body_sha256=sha(target[WALK]),
            source=dict(path=str(P/'walk.hex'),encoding='hex',offset=0,length=len(body),
                        body_sha256=sha(body)),source_kind='first-party clean-room rebuild',
            boundary_basis='Whole #115 .text FDE and three callers versus complete rustc 1.95.0 STT_FUNC',
            evidence=str(P/'records.json'),relocations=None)
        blobs['candidate.json']=encode(dict(schema_version=1,windows=[candidate],
            evidence_sha256={str(P/name):sha(blobs[name]) for name in ['walk.hex','records.json']}))
        for name,b in blobs.items():
            (W/name).write_bytes(b)
            print(sha(b),name)
        if '--compare' in os.sys.argv:
            for name,b in blobs.items():
                check((P/name).read_bytes()==b,name+' drift')
            print('all retained outputs agree')

if __name__=='__main__':
    main()
