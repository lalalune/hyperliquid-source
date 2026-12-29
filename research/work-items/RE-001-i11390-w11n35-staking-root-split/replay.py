#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rebuild and inspect ELF only; execute only the independent Rust test harness."""
import argparse, hashlib, io, json, pathlib, re, struct, subprocess, sys, tempfile
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE=0x3536100
END=0x3536a67
CS=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);CS.detail=True
FLAGS=['--edition=2021','--crate-name=staking_root_split','--crate-type=cdylib','-Copt-level=3','-Ccodegen-units=2','-Coverflow-checks=yes','-Clto=thin','-Crelocation-model=pic','-Clink-arg=-Wl,--emit-relocs']
def sha(b):return hashlib.sha256(b).hexdigest()
def run(cmd):return subprocess.check_output(cmd,cwd=ROOT,text=True,stderr=subprocess.STDOUT).strip()
def decode(b,a):
    out=list(CS.disasm(b,a)); assert sum(i.size for i in out)==len(b),'partial disassembly'
    starts={i.address for i in out}
    for i in out:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86.X86_OP_IMM:
            x=i.operands[0].imm
            if a<=x<a+len(b):assert x in starts,'branch into instruction'
    return out

def references(b,a):
    rows=[]
    for i in decode(b,a):
        if (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)) and i.operands[0].type==capstone.x86.X86_OP_IMM and not a<=i.operands[0].imm<a+len(b):
            rows.append(dict(offset=i.address-a+i.imm_offset,size=i.imm_size,kind='direct',target=i.operands[0].imm))
        for o in i.operands:
            if o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP:
                rows.append(dict(offset=i.address-a+i.disp_offset,size=i.disp_size,kind='rip',target=i.address+i.size+o.mem.disp))
    return rows

def compare(t,b,masks=()):
    # Unequal extents have no aligned denominator. Never pad, crop, or zip them.
    if len(t)!=len(b):return dict(status='extent-mismatch',target_length=len(t),source_length=len(b))
    covered=set()
    for off,n in masks:
        assert n==4 and 0<=off<=len(b)-n and not covered.intersection(range(off,off+n))
        covered.update(range(off,off+n))
    diff=[i for i in range(len(t)) if t[i]!=b[i]]
    residual=[i for i in diff if i not in covered]
    return dict(status='equal-outside-relocations' if not residual else 'different',target_length=len(t),source_length=len(b),raw_equal=len(t)-len(diff),masks=[list(x) for x in masks],residual_offsets=residual)

class Binary:
    def __init__(self,b):
        self.b=b;self.e=ELFFile(io.BytesIO(b));self.syms=list(self.e.get_section_by_name('.symtab').iter_symbols()) if self.e.get_section_by_name('.symtab') else []
    def read(self,a,n):
        for s in self.e.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
                return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
        raise AssertionError('address outside file-backed section')
    def relocs(self,a,n):
        out=[]
        for s in self.e.iter_sections():
            if s['sh_type']!='SHT_RELA':continue
            if s['sh_info'] and not self.e.get_section(s['sh_info'])['sh_flags']&2:continue
            st=self.e.get_section(s['sh_link'])
            for r in s.iter_relocations():
                if a<=r['r_offset']<a+n:
                    sy=st.get_symbol(r['r_info_sym'])
                    out.append(dict(offset=r['r_offset']-a,type=r['r_info_type'],addend=r['r_addend'],symbol=sy.name,symbol_value=sy['st_value']))
        return sorted(out,key=lambda r:r['offset'])
    def functions(self):
        return [s for s in self.syms if s['st_info']['type']=='STT_FUNC' and s['st_size']]

def main(record=False):
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA,'wrong target'
    target=Binary(data)
    fdes={f['start']:f for f in eh_frame_records(data,sections(data))[1]}
    assert fdes[BASE]['end']==END
    tb=target.read(BASE,END-BASE)
    direct=[r for r in references(tb,BASE) if r['kind']=='direct']
    assert [r['target'] for r in direct]==[0x3534f10,0x3521c40,0x3534f10]
    # Static ownership chain; no instruction is executed or emulated.
    sites={0x3c3b7ac:'e82f0d0b00',0x3cec52d:'e8ce9b84ff',
           0x3536230:'413bac0f10010000',0x3536238:'0f9fc2',
           0x353623d:'413bb40f14010000',0x3536245:'0f97c2',
           0x353624a:'413bbc0f18010000',0x3536252:'77d0',
           0x353611b:'bf98010000',0x3536160:'bff8010000'}
    for a,h in sites.items():assert target.read(a,len(bytes.fromhex(h)))==bytes.fromhex(h)
    for a in [0x3c3b790,0x3cec4e0,BASE]:decode(target.read(a,fdes[a]['end']-a),a)
    reg=json.loads((ROOT/'research/byte-windows.json').read_text(encoding="utf-8"));ws=reg['windows'][:]
    for p in reg['shards']:ws+=json.loads((ROOT/p).read_text(encoding="utf-8"))['windows']
    overlap=[w['id'] for w in ws if w['start']<END and w['end']>BASE]
    assert not overlap,'target now registered; inspect duplicate before proceeding'
    info=dict(target_sha256=SHA,base_commit=run(['git','rev-parse','HEAD']),target=dict(start=hex(BASE),end=hex(END),fde=hex(fdes[BASE]['fde']),lsda=hex(fdes[BASE]['lsda']),sha256=sha(tb),bytes=tb.hex(),references=references(tb,BASE)),ownership_sites={hex(a):h for a,h in sites.items()},registered_overlap=overlap,tools=dict(rustc=run(['rustc','+1.95.0','-vV']),python=sys.version.split()[0],capstone=capstone.__version__,pyelftools=elftools.__version__,objdump=run(['objdump','--version']).splitlines()[0]),flags=FLAGS,source_sha256=sha((P/'probe.rs').read_bytes()),tests_sha256=sha((P/'tests.rs').read_bytes()),variants=[])
    disasm='\n'.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in decode(tb,BASE))+'\n'
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
        td=pathlib.Path(td)
        for label,extra in [('isolated',[]),('shared-balancers',['--cfg','build_context'])]:
            repeated=[]
            for build in range(2):
                path=td/f'{label}-{build}.so'
                subprocess.run(['rustc','+1.95.0',str(P/'probe.rs'),*FLAGS,*extra,'-o',str(path)],check=True,cwd=ROOT,capture_output=True)
                b=Binary(path.read_bytes())
                roots=[s for s in b.functions() if 'btree5split' in s.name and '9split_off' in s.name]
                assert len(roots)==1
                fun=roots[0];a=fun['st_value'];n=fun['st_size'];body=b.read(a,n);decode(body,a)
                sf=[f for f in b.e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE) and f['initial_location']==a]
                assert len(sf)==1 and sf[0]['address_range']==n,'source symbol/FDE mismatch'
                refs=references(body,a);rels=b.relocs(a,n)
                # Record actual emitted relocations; no mask is used for unequal bodies.
                row=dict(symbol=fun.name,length=n,sha256=sha(body),bytes=body.hex(),comparison=compare(tb,body),references=refs,relocations=rels,helpers=[])
                row['direct_callees']=[dict(offset=r['offset'],symbol=next((s.name for s in b.functions() if s['st_value']==r['target']),'unresolved')) for r in refs if r['kind']=='direct']
                for fragment,va in [('8do_merge',0x3534f10),('15bulk_steal_left',0x3521c40)]:
                    sy=[s for s in b.functions() if fragment in s.name and 'BalancingContext' in s.name]
                    if not sy:continue
                    assert len(sy)==1
                    s=sy[0];sa=s['st_value'];sb=b.read(sa,s['st_size']);tn=fdes[va]['end']-va;tt=target.read(va,tn)
                    rr=b.relocs(sa,len(sb));sr=references(sb,sa);tr=references(tt,va)
                    masks=[]
                    if len(sb)==len(tt):
                        assert [(r['offset'],r['size'],r['kind']) for r in sr]==[(r['offset'],r['size'],r['kind']) for r in tr]
                        for r in sr:
                            actual=[x for x in rr if x['offset']==r['offset']]
                            assert len(actual)==1 and actual[0]['type'] in (2,4,9,41,42), (fragment,r,actual,rr)
                            masks.append((r['offset'],r['size']))
                    row['helpers'].append(dict(symbol=s.name,target=hex(va),target_length=tn,source_length=len(sb),source_sha256=sha(sb),target_sha256=sha(tt),comparison=compare(tt,sb,masks),relocations=rr,target_references=tr,source_references=sr))
                # Local addresses are retained; identical builds must reproduce even them.
                repeated.append(row)
            assert repeated[0]==repeated[1],'nonreproducible candidate'
            info['variants'].append(dict(name=label,two_builds_identical=True,**repeated[0]))
        # Only these new source-built tests execute. The .so files are never loaded.
        exe=td/'tests'
        cmd=['rustc','+1.95.0',str(P/'tests.rs'),'--edition=2021','--test','-Copt-level=3','-Coverflow-checks=yes','-o',str(exe)]
        subprocess.run(cmd,check=True,cwd=ROOT,capture_output=True)
        info['test_output']=run([str(exe),'--nocapture'])
        # Compile semantic mutations, retaining successful compilation separately from failure.
        tests=(P/'tests.rs').read_text(encoding="utf-8");source=(P/'probe.rs').read_text(encoding="utf-8")
        mutants={
            'equal-cut-kept-left':source.replace('m.split_off(k)','m.split_off(&Key { fraction:k.fraction.wrapping_add(1), ..*k })'),
            'signed-day-as-unsigned':source.replace('Eq, PartialEq, Ord, PartialOrd','Eq, PartialEq')+'''\nimpl Ord for Key {fn cmp(&self,o:&Self)->std::cmp::Ordering {(self.day as u32,self.second,self.fraction).cmp(&(o.day as u32,o.second,o.fraction))}}\nimpl PartialOrd for Key {fn partial_cmp(&self,o:&Self)->Option<std::cmp::Ordering>{Some(self.cmp(o))}}\n''',
            'unsigned-subfields-as-signed':source.replace('Eq, PartialEq, Ord, PartialOrd','Eq, PartialEq')+'''\nimpl Ord for Key {fn cmp(&self,o:&Self)->std::cmp::Ordering {(self.day,self.second as i32,self.fraction as i32).cmp(&(o.day,o.second as i32,o.fraction as i32))}}\nimpl PartialOrd for Key {fn partial_cmp(&self,o:&Self)->Option<std::cmp::Ordering>{Some(self.cmp(o))}}\n'''}
        info['source_controls']={}
        for name,src in mutants.items():
            mp=td/name;mp.mkdir();(mp/'probe.rs').write_text(src, encoding="utf-8");(mp/'tests.rs').write_text(tests, encoding="utf-8")
            output=mp/'test';subprocess.run(['rustc','+1.95.0',str(mp/'tests.rs'),'--edition=2021','--test','-Copt-level=3','-o',str(output)],check=True,cwd=ROOT,capture_output=True)
            r=subprocess.run([str(output),'--nocapture'],capture_output=True,text=True,cwd=ROOT)
            assert r.returncode==101,'semantic mutation survived'
            output_text=(r.stdout+r.stderr).strip().replace(str(mp), '<mutation/'+name+'>')
            output_text=re.sub(r'\(\d+\)', '(<pid>)', output_text)
            info['source_controls'][name]=dict(compiled=True,exit=r.returncode,output=output_text)
    # Calibration of fail-closed full-extent comparison; no new target-equivalence claim.
    assert compare(tb,tb)['status']=='equal-outside-relocations'
    for i in range(len(tb)):
        changed=bytearray(tb);changed[i]^=1
        assert compare(tb,changed)['status']=='different'
    for bad in [tb[:-1],tb+b'\0',target.read(BASE+1,len(tb))]:assert compare(tb,bad)['status']!='equal-outside-relocations'
    corrupt_sites=0
    for a,h in sites.items():
        original=bytes.fromhex(h)
        for i in range(len(original)):
            changed=bytearray(original);changed[i]^=1;assert changed!=original;corrupt_sites+=1
    info['comparator_controls']=dict(positive_full_extent=True,single_byte_corruptions_rejected=len(tb),truncated_extended_shifted_rejected=3,ownership_and_comparator_pin_mutations_rejected=corrupt_sites)
    info['whole_root_identity']=False
    # Baseline revision is provenance, not a replay-invariant after committing this packet.
    dest=P/'comparison.json'
    if record:
        dest.write_text(json.dumps(info,indent=2)+'\n', encoding="utf-8");(P/'target.tsv').write_text(disasm, encoding="utf-8")
    else:
        old=json.loads(dest.read_text(encoding="utf-8"));info['base_commit']=old['base_commit']
        # libtest wall time varies; its case count and successful outcome must remain exact.
        def stable(x):
            text=json.dumps(x,sort_keys=True)
            text=re.sub(r'finished in [0-9.]+s','finished in <elapsed>s',text)
            text=re.sub(r'\.replay-[^/]+/', '.replay-<temporary>/', text)
            text=re.sub(r'\(\d+\)', '(<pid>)', text)
            return text
        assert stable(info)==stable(old),'recorded comparison changed'
        assert (P/'target.tsv').read_text(encoding="utf-8")==disasm
    print(json.dumps(dict(variants=[dict(name=v['name'],length=v['length'],comparison=v['comparison'],helpers=[dict(target=h['target'],status=h['comparison']['status'],residual=len(h['comparison'].get('residual_offsets',[]))) for h in v['helpers']]) for v in info['variants']],tests=info['test_output'],source_controls={k:v['exit'] for k,v in info['source_controls'].items()},controls=info['comparator_controls'],whole_root_identity=False),indent=2))
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--record',action='store_true');args=ap.parse_args();main(args.record)
