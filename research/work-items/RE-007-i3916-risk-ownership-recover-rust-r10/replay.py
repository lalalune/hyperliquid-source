#!/usr/bin/env python3
"""MIT. Compile authored Rust only; statically compare authenticated #115."""
import hashlib, importlib.util, io, json, os, resource, struct, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode=True
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[2]
READER=ROOT/'research/work-items/RE-007-i3916-risk-ownership-pending-job-drop/replay.py'
spec=importlib.util.spec_from_file_location('prior',READER); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); MD.detail=True
START=0x5bc0aa0; SIZE=159
FLAGS=['--edition=2021','-C','opt-level=3','-C','panic=unwind']
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    p=subprocess.run(args,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    assert p.returncode==0, p.stdout
    return p.stdout

def decode(b,start):
    ins={i.address:i for i in MD.disasm(b,start)}
    assert sum(i.size for i in ins.values())==len(b)
    for i in ins.values():
        if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM: assert i.operands[0].imm in ins
    return ins

def rows(raw,ins,start,end):
    assert raw[:2]==b'\xff\x9b'
    off,p=m.uleb(raw,2); base=p+off
    assert raw[p]==1; p+=1
    size,p=m.uleb(raw,p); stop=p+size; result=[]
    assert stop<=base<len(raw)
    while p<stop:
        a,p=m.uleb(raw,p); n,p=m.uleb(raw,p); pad,p=m.uleb(raw,p); action,p=m.uleb(raw,p)
        assert start+a in ins and (start+a+n in ins or start+a+n==end)
        assert pad==0 or start+pad in ins
        result.append([a,n,pad,action])
    assert p==stop and raw[stop:stop+2]==b'\x7f\x00' and not any(raw[stop+2:base]) and raw[base]==0
    return result

def target():
    t=m.v.Target(); prior=json.loads((HERE/'prior-helper.json').read_text(encoding="utf-8")); old=prior['helper']
    assert t.fde_extent(START)==SIZE
    b=t.read(START,SIZE); assert sha(b)==old['body_sha256']; ins=decode(b,START)
    with m.v.TARGET.open('rb') as h:
        elf=ELFFile(h); sec=elf.get_section_by_name('.eh_frame')
        c=CallFrameInfo(io.BytesIO(sec.data()),sec['sh_size'],sec['sh_addr'],elf.get_dwarf_info().structs,for_eh_frame=True)
        f=c._parse_entry_at(t._fdes[0][START]-sec['sh_addr'])
        assert f['initial_location']==START and f['address_range']==SIZE
        assert f.lsda_pointer==int(old['lsda_va'],16) and f.cie.augmentation_dict['LSDA_encoding']==27
        raw=m.read(t,f.lsda_pointer,len(bytes.fromhex(old['lsda_hex'])))
    assert raw.hex()==old['lsda_hex']
    r=rows(raw,ins,START,START+SIZE)
    sec=t.secs['.rela.dyn']; rel={}
    for p in range(sec['offset'],sec['offset']+sec['size'],24):
        off,info,add=struct.unpack_from('<QQq',t.blob,p)
        if info==8: rel[off]=add
    for a,(slot,dest) in prior['references'].items():
        a=int(a,16)
        i=ins[a] if a in ins else next(MD.disasm(t.read(a,6),a))
        mem=i.operands[0].mem
        assert i.mnemonic=='call' and i.operands[0].type==X86_OP_MEM and mem.base==X86_REG_RIP
        assert a+i.size+mem.disp==int(slot,16) and rel[int(slot,16)]==int(dest,16)
    controls=[]
    def reject(name,fn):
        try: fn()
        except (AssertionError,ValueError,KeyError,IndexError): controls.append(name)
        else: raise AssertionError('survived: '+name)
    reject('short decode',lambda:decode(b[:-1],START))
    reject('non FDE start',lambda:t.fde_extent(START+1))
    reject('short LSDA',lambda:rows(raw[:-4],ins,START,START+SIZE))
    reject('LSDA encoding',lambda:rows(b'\xfe'+raw[1:],ins,START,START+SIZE))
    reject('missing wait landing',lambda:rows(raw,{a:i for a,i in ins.items() if a!=0x5bc0acd},START,START+SIZE))
    # Check the semantic operands independently of the complete body hash.
    contract={0xb:('mov','rax, qword ptr [rsi + 8]'),0xf:('cmp','rax, 3'),0x13:('jne','0x5bc0ac1'),
      0x21:('add','rsi, 8'),0x36:('je','0x5bc0add'),0x44:('je','0x5bc0b07'),
      0x57:('cmp','rax, 0x11'),0x76:('je','0x5bc0b39'),0x89:('cmp','rax, 0x11')}
    def contract_check(data):
        d=decode(data,START)
        for off,pair in contract.items(): assert (d[START+off].mnemonic,d[START+off].op_str)==pair
    contract_check(b)
    for off in contract:
        mutated=bytearray(b); mutated[off+ins[START+off].size-1]^=1
        reject('operand '+hex(off),lambda mutated=mutated:contract_check(bytes(mutated)))
    return {'sha256':m.v.TARGET_SHA256,'body_sha256':sha(b),'start':hex(START),'size':SIZE,'rows':r,
      'prior_helper_unchanged':True,'static_controls':controls},b,ins

def object_record(path):
    with path.open('rb') as h:
        elf=ELFFile(h); symtab=elf.get_section_by_name('.symtab'); result={}; excerpts=[]
        for sym in symtab.iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or not sym['st_size']: continue
            sec=elf.get_section(sym['st_shndx']); b=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
            d=decode(b,0); reloc=[]
            for s in elf.iter_sections():
                if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
                    syms=elf.get_section(s['sh_link'])
                    for r in s.iter_relocations():
                        symbol=syms.get_symbol(r['r_info_sym']); name=symbol.name
                        if not name and isinstance(symbol['st_shndx'],int): name=elf.get_section(symbol['st_shndx']).name
                        reloc.append([r['r_offset'],r['r_info_type'],name,r['r_addend']])
            result[sym.name]={'size':len(b),'sha256':sha(b),'bytes':b.hex(),'relocations':reloc}
            excerpts.extend(f'{sym.name}+{a:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}'.rstrip()+'\n' for a,i in d.items())
        sec=elf.get_section_by_name('.gcc_except_table.recover'); raw=sec.data()
        body=bytes.fromhex(result['recover']['bytes']); ins=decode(body,0)
        rr=rows(raw,ins,0,len(body))
        calls=[]
        rels=result['recover']['relocations']
        for a,i in ins.items():
            if i.mnemonic!='call': continue
            owners=[r for r in rr if r[0]<=a and a+i.size<=r[0]+r[1]]
            assert len(owners)==1
            names=[r[2] for r in rels if a<=r[0]<a+i.size]
            calls.append({'offset':a,'callee':names or [i.op_str],'landing':owners[0][2],'action':owners[0][3]})
        wait=next(x for x in calls if x['callee']==['wait_sibling'])
        resume=next(x for x in calls if x['callee']==['resume_payload'])
        dynamic=next(x for x in calls if x['callee']==['rax'])
        assert wait['landing'] and wait['action']==0 and resume['landing']==0
        assert dynamic['landing'] and dynamic['action']==1
        # Retain actual emitted unwind ranges, including the separate allocation helper.
        fdes=[int(f['address_range']) for f in elf.get_dwarf_info().EH_CFI_entries() if 'initial_location' in f.header]
        assert sorted(fdes)==sorted(x['size'] for x in result.values())
        return {'functions':result,'lsda_hex':raw.hex(),'rows':rr,'calls':calls,'fde_sizes':sorted(fdes)},''.join(excerpts)

def main():
    version=run(['rustc','+1.95.0','--version']).strip(); assert version=='rustc 1.95.0 (59807616e 2026-04-14)'
    t,body,ins=target(); work=ROOT/'work/worker23-r10'; work.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as td:
        tmp=Path(td); source=HERE/'recover.rs'; objects=[]
        for n in range(2):
            obj=tmp/f'build{n}.o'
            run(['rustc','+1.95.0',*FLAGS,'--crate-type=lib','--emit=obj',str(source),'-o',str(obj)]); objects.append(obj.read_bytes())
        assert objects[0]==objects[1]
        record,excerpt=object_record(tmp/'build0.o')
        exe=tmp/'tests'; run(['rustc','+1.95.0',*FLAGS,'--test',str(source),'-o',str(exe)])
        tests=run([str(exe),'--test-threads=1']); print(tests.strip())
        def no_core(): resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        env=dict(os.environ,RECOVER_R10_DOUBLE_UNWIND='1')
        child=subprocess.run([str(exe),'--exact','tests::double_unwind_child','--nocapture'],env=env,
            preexec_fn=no_core,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        assert child.returncode==-6 and 'panic in a destructor during cleanup' in child.stdout,child.stdout
        print('PASS authored double-unwind subprocess: SIGABRT, core dumps disabled')
        mutations=[('latch completion','!= 3','!= 2'),('missing wait','wait_sibling(worker, &latch.state);',''),
          ('wrong latch field','&latch.state);','&AtomicUsize::new(latch.opaque));'),
          ('lost destructor','if let Some(drop) = (*self.meta).drop { drop(self.data); }',''),
          ('wrong allocation guard','if m.size != 0','if m.size == 0'),
          ('lost alignment flags','m.align.trailing_zeros()','0')]
        for name,before,after in mutations:
            text=source.read_text(encoding="utf-8"); assert text.count(before)==1
            mutant=tmp/'mutant.rs'; mutant.write_text(text.replace(before,after), encoding="utf-8")
            run(['rustc','+1.95.0',*FLAGS,'--test',str(mutant),'-o',str(exe)])
            p=subprocess.run([str(exe),'--test-threads=1'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            assert p.returncode!=0 and 'test result: FAILED' in p.stdout, (name,p.stdout)
            print('REJECT Rust mutation:',name)
    result={'target':t,'rustc':version,'flags':FLAGS,'source_sha256':sha(source.read_bytes()),
      'reader_sha256':sha(READER.read_bytes()),'double_unwind_child_signal':6,'two_object_builds_equal':True,'object_sha256':sha(objects[0]),
      'source':record,'comparison':'extent-mismatch','raw_equal':False,'normalization_masks':[],
      'rust_mutations_rejected':[x[0] for x in mutations]}
    assert len(bytes.fromhex(record['functions']['recover']['bytes']))!=len(body)
    original=''.join(f'{a:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}\n' for a,i in ins.items())
    for name,data in [('comparison.json',json.dumps(result,indent=2)+'\n'),('comparison.tsv','TARGET\n'+original+'SOURCE\n'+excerpt)]:
        if '--write' in sys.argv: (HERE/name).write_text(data, encoding="utf-8")
        else: assert (HERE/name).read_text(encoding="utf-8")==data,name+' drift'
    print('PASS: original helper unchanged; two identical offline Rust object builds; target/static controls',len(t['static_controls']))
    print('Complete recover extents target/source:',SIZE,record['functions']['recover']['size'],'; no identity credit')
if __name__=='__main__': main()
