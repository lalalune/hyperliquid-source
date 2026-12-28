#!/usr/bin/env python3
"""Static joined scalar path; executes only freshly compiled independent Rust."""
import hashlib, io, json, shutil, struct, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from scalar_oracle import Machine as HexMachine
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/'work/w34-human-result';W.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
import evm_call_outcome_codec_115 as c
import dex_registry_entry_stages_115 as d
import fde_extents
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,cwd=ROOT,**kw):return subprocess.run(args,cwd=cwd,text=True,capture_output=True,check=True,**kw)

def main():
    pins=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
    for name,digest in pins['sources'].items():assert sha((ROOT/name).read_bytes())==digest,name
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==c.SHA115==pins['target_sha256']
    image=c.Image(data);leaf=d.Image(data)
    _,fdes,_=fde_extents.fde_extents(data)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    decoded={};records=[]
    for start in [0x5af5570,0x531cd60,0x57cfd20,0x57cf5d0,0x58603e0]:
        end=next(f['end'] for f in fdes if f['start']==start)
        body=image.read(start,end-start);ins=list(md.disasm(body,start));decoded[start]=ins
        assert sum(i.size for i in ins)==end-start
        bounds={i.address for i in ins}
        for i in ins:
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):assert int(i.op_str,16) in bounds
        records.append(dict(start=hex(start),end=hex(end),sha256=sha(body),instructions=len(ins),calls=[dict(site=hex(i.address),raw=i.bytes.hex(),operand=i.op_str) for i in ins if i.mnemonic=='call']))
    for caller,callee in [(0x5af5570,0x57cfd20),(0x5af5570,0x531cd60),(0x531cd60,0x58603e0),(0x531cd60,0x57cf5d0)]:
        assert any(i.mnemonic=='call' and i.op_str==hex(callee) for i in decoded[caller])
    assert image.read(0x455d40,16)==b'0123456789abcdef'
    elf=ELFFile(io.BytesIO(data));rels=[]
    wanted={0x64df480:0x6355830,0x64df498:0x141e264,0x64df4a0:0x635de30,0x64df520:0x1681da0,0x64dfa60:0x6500098,0x64dfa68:0x5cadd50}
    for sec in elf.iter_sections():
        if sec['sh_type']!='SHT_RELA':continue
        for r in sec.iter_relocations():
            slot=r['r_offset']
            if slot in wanted:
                assert (r['r_info_type'],r['r_addend'])==(8,wanted[slot]);rels.append([hex(slot),8,hex(r['r_addend'])])
            if slot==0x64df508:
                symbol=elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name
                assert (r['r_info_type'],symbol,r['r_addend'])==(6,'memcpy',0);rels.append([hex(slot),6,symbol])
    assert len(rels)==7
    coverage=set();events=[];active={};owned=0x51000000
    def reserve(m,a):
        ptr,ln,n,align,size=a[:5]
        assert ptr==c.VEC_BASE and ln==m.load(ptr+16,8) and (align,size)==(1,1)
        cap=m.load(ptr,8);assert cap-ln<n
        m.store(ptr,max(cap*2,ln+n,8),8);events.append(['reserve',ln,n]);return 0
    def copy(m,a):
        dst,src,n=a[:3]
        assert active.get('owned')==n and src==owned
        assert dst==c.DATA_BASE+m.load(c.VEC_BASE+16,8)
        assert m.load(c.VEC_BASE,8)-m.load(c.VEC_BASE+16,8)>=n
        for k in range(n):m.store(dst+k,m.load(src+k,1),1)
        events.append(['copy',n]);m.regs[0]=dst
    def leaf_call(entry):
        def invoke(parent,a):
            old=d.STACK_TOP;d.STACK_TOP=c.STACK_TOP-0x2000
            try:
                def grow(m,args):reserve(m,args);m.regs[0]=0
                m=d.Machine(leaf,{0x57cfd20,0x57cf5d0},{0x5963a10:grow,0x64df508:copy},{},coverage)
                m.mem=parent.mem
                for reg,val in zip((7,6,2,1,8),a):m.regs[reg]=val
                m.run(entry)
                assert (m.load(a[0],8) if entry==0x57cfd20 else m.regs[0])==2
                return m.regs[0]
            finally:d.STACK_TOP=old
        return invoke
    def formatter(parent,a):
        out,ptr,n=a[:3];assert ptr==c.IN_BASE+0x100 and not active
        payload=bytes(parent.load(ptr+j,1) for j in range(n))
        m=HexMachine(image,decoded[0x58603e0],payload);m.run();coverage.update(m.trace)
        text=m.output();assert m.events==[(0x64df480,(2*n+2,0x10000000,n))],m.events
        # Transfer the actual returned descriptor/data between interpreter address spaces.
        # The allocator's synthetic address differs; no target instruction is replaced.
        active['owned']=len(text)
        for j,b in enumerate(text):parent.store(owned+j,b,1)
        for off,v in [(0,len(text)),(8,owned),(16,len(text))]:parent.store(out+off,v,8)
        events.append(['allocate',len(text)]);return m.reg.get('rax',0)
    def cleanup(m,a):
        assert a[:3]==(owned,active['owned'],0)
        events.append(['free',active.pop('owned')]);return 0
    def adapter(parent,a):
        old=c.STACK_TOP;c.STACK_TOP-=0x1000
        try:
            m=c.Machine(image,{0x58603e0:formatter,0x57cf5d0:leaf_call(0x57cf5d0),('slot',0x64df4a0):cleanup})
            m.mem=parent.mem
            for reg,val in zip((7,6,2,1,8),a):m.regs[reg]=val
            m.run(0x531cd60);coverage.update(m.trace);return m.regs[0]
        finally:c.STACK_TOP=old
    def oracle(case):
        tag,flag,gas,n,prefix,cap=case;events.clear();assert not active
        m=c.Machine(image,{0x57cfd20:leaf_call(0x57cfd20),0x531cd60:adapter,0x5963a10:reserve})
        for off,v in [(0,tag),(8,gas),(16,n),(24,c.IN_BASE+0x100),(32,n)]:m.store(c.IN_BASE+off,v,8)
        for k in range(n):m.store(c.IN_BASE+0x100+k,(k*73+19)&255,1)
        for off,v in [(0,cap),(8,c.DATA_BASE),(16,prefix),(24,(flag<<24)|(1<<16))]:m.store(c.VEC_BASE+off,v,8)
        for k in range(prefix):m.store(c.DATA_BASE+k,0x71,1)
        for k in range(24):m.store(c.OUT_BASE+k,0xa5,1)
        m.regs.update({7:c.OUT_BASE,6:c.IN_BASE,2:c.VEC_BASE});m.run(0x5af5570,limit=2000);coverage.update(m.trace)
        assert m.load(c.OUT_BASE,8)==0x8000000000000004 and m.load(c.OUT_BASE+8,16)==int.from_bytes(b'\xa5'*16,'little')
        assert not active
        assert sum(e[0]=='free' for e in events)==(tag==0)
        out=bytes(m.load(c.DATA_BASE+k,1) for k in range(m.load(c.VEC_BASE+16,8)))
        return f'{m.load(c.VEC_BASE,8)}\t{out.hex()}',list(events)
    cases=[]
    for gas in [0,127,128,255,256,65535,65536,2**32-1,2**32,2**64-1]:
        for n in [0,1,14,15,16,126,127,128]:
            for flag in [0,1]:
                for prefix,spare in [(0,0),(3,1),(3,2*n+40)]:cases.append((0,flag,gas,n,prefix,prefix+spare))
    for n in [32766,32767,32768]:
        for flag in [0,1]:cases.append((0,flag,2**64-1,n,3,3))
    for tag in [1,2,3]:
        for flag in [0,1]:
            for cap in [0,1,8,32]:cases.append((tag,flag,0,0,0,cap))
    for spare in range(38):cases.append((0,1,128,15,0,spare))
    cases=list(dict.fromkeys(cases));rows=[oracle(case) for case in cases];expected=[r[0] for r in rows];normal=set(coverage)
    stdin=''.join(' '.join(map(str,c))+'\n' for c in cases)
    mutants={'wrong-layout':('result_human.rs','write_envelope(value, struct_as_map,','write_envelope(value, !struct_as_map,'),'raw-bytes-as-text':('result_human.rs','crate::result_hex::format_result_bytes(bytes)','String::from_utf8_lossy(bytes).into_owned()'),'drop-prefix':('result_human.rs','    struct HumanWriter','    output.clear();\n    struct HumanWriter'),'gas-endian':('result_human.rs','value.to_be_bytes()','value.to_le_bytes()'),'omit-hex-prefix':('result_hex.rs','output.push_str("0x");','output.push_str("");')}
    builds={}
    for label in ['build-a','build-b','debug',*mutants]:
        dest=W/label;dest.mkdir(exist_ok=True)
        for name in ['lib.rs','envelope.rs']:shutil.copyfile(ROOT/'src/node115-read-precompile-result/src'/name,dest/name)
        for name in ['result_human.rs','result_hex.rs']:shutil.copyfile(ROOT/'src/evm/src'/name,dest/name)
        if label in mutants:
            name,old,new=mutants[label];p=dest/name;s=p.read_text(encoding="utf-8");assert s.count(old)==1;(dest/name).write_text(s.replace(old,new), encoding="utf-8")
        (dest/'human.rs').write_text('pub mod result_hex;\npub mod result_human;\n', encoding="utf-8")
        flags=['--edition=2021','-C','opt-level='+('0' if label=='debug' else '3'),'--remap-path-prefix',f'{dest}=/recovered']
        lib=dest/'libnode115_read_precompile_result.rlib'
        run(['rustc',*flags,'--crate-type=rlib','--crate-name=node115_read_precompile_result','lib.rs','-o',str(lib)],cwd=dest)
        human=dest/'libhuman_recovery.rlib'
        run(['rustc',*flags,'--crate-type=rlib','--crate-name=human_recovery','human.rs','--extern',f'node115_read_precompile_result={lib}','-o',str(human)],cwd=dest)
        exe=dest/'probe';run(['rustc',*flags,str(P/'probe.rs'),'--extern',f'node115_read_precompile_result={lib}','--extern',f'human_recovery={human}','-L',str(dest),'-o',str(exe)],cwd=dest)
        got=run([str(exe)],input=stdin).stdout.splitlines();assert len(got)==len(expected)
        bad=[i for i,(a,b) in enumerate(zip(got,expected)) if a!=b]
        if label in mutants:assert bad,label
        else:assert not bad,[(cases[i],got[i][:100],expected[i][:100]) for i in bad[:3]]
        builds[label]=dict(mismatches=len(bad),rlib_sha256=sha(human.read_bytes()))
    assert builds['build-a']==builds['build-b']
    assert image.read(0x57cf5de,3)==bytes.fromhex('83fb20')
    original=leaf;leaf=d.PatchedImage(data,{0x57cf5e0:33})
    # Compare equal-capacity cases; mutate only scratch target cutoff 32 to 33.
    wrong=oracle((0,0,0,15,0,100))[0];leaf=original
    assert wrong!=oracle((0,0,0,15,0,100))[0]
    for r in records:r['reached']=sum(i.address in normal for i in decoded[int(r['start'],16)])
    raw='\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for ins in decoded.values() for i in ins if i.mnemonic=='call')+'\n'
    (W/'observations.txt').write_text(raw, encoding="utf-8")
    if (P/'observations.txt').exists():assert (P/'observations.txt').read_text(encoding="utf-8")==raw
    records_out=[dict(case=case,capacity=int(row[0].split('\t')[0]),output_sha256=sha(bytes.fromhex(row[0].split('\t')[1])),events=row[1]) for case,row in zip(cases,rows)]
    (W/'cases.json').write_text(json.dumps(records_out,indent=2)+'\n', encoding="utf-8")
    print(json.dumps(dict(target_sha256=c.SHA115,cases=len(cases),cases_sha256=sha(json.dumps(records_out,sort_keys=True).encode()),bodies=records,relocations=rels,builds=builds,target_corruption_rejected=True,compiler=run(['rustc','--version']).stdout.strip(),capstone=capstone.__version__),indent=2))
if __name__=='__main__':main()
