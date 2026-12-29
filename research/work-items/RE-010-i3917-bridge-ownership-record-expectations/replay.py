#!/usr/bin/env python3
"""MIT. Offline source-backed diagnostic data closure and event-record ownership."""
import hashlib, io, json, os, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent; ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import elf_index, fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASES=[0x1b18ec0,0x31e8440,0x48fc5f0]
WRAPPERS=[0x17b2160,0x2f3e1b0,0x478e610]
GROUPS=[0x1221,0x154d,0x16de,0x1709,0x19b7]
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
    if not ok:raise ValueError(msg)
class Obj:
    def __init__(self,p):
        self.e=ELFFile(io.BytesIO(p.read_bytes()));self.syms=self.e.get_section_by_name('.symtab')
    def rels(self,idx):
        out=[]
        for sec in self.e.iter_sections():
            if sec['sh_type']=='SHT_RELA' and sec['sh_info']==idx:
                for r in sec.iter_relocations():out.append((r['r_offset'],r['r_info_type'],r['r_addend'],self.syms.get_symbol(r['r_info_sym'])))
        return sorted(out,key=lambda r:r[0])
def build(out,tests):
    source=out/'source';source.mkdir(parents=True)
    for name in ['probe.rs','Cargo.lock']:shutil.copyfile(P/name,source/name)
    (source/'Cargo.toml').write_text((P/'Cargo.toml').read_text(encoding="utf-8").replace('../../../src/',str(ROOT/'src')+'/'), encoding="utf-8")
    env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(out/'target'))
    for k in list(env):
        if k.startswith('CARGO_PROFILE_'):del env[k]
    env['RUSTFLAGS']=f'-C save-temps --remap-path-prefix={ROOT}=/repo --remap-path-prefix={out}=/probe'
    cmd=['cargo','+1.95.0','--config','source.crates-io.replace-with="vendored"','--config',f'source.vendored.directory="{ROOT}/src/node-runtime/vendor"']
    with (out/'build.log').open('w') as log:
        subprocess.run(cmd+['build','--release','--locked','--offline','--manifest-path',str(source/'Cargo.toml')],env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
        if tests:
            env['CARGO_TARGET_DIR']=str(out/'tests')
            subprocess.run(cmd+['test','--release','--locked','--offline','--manifest-path',str(source/'Cargo.toml')],env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    return extract(out)
def extract(out):
    objs=[Obj(p) for p in sorted((out/'target/release/deps').glob('bridge_record_probe-*.rcgu.o')) if p.read_bytes()[:4]==b'\x7fELF']
    formats=[];descs=[];vtables=[]
    for o in objs:
        for s in o.syms.iter_symbols():
            if s['st_info']['type']=='STT_FUNC' and s['st_size'] and '$RF$str$u20$as$u20$serde_core..de..Expected' in s.name:
                raw=o.e.get_section(s['st_shndx']).data()
                need(s['st_value']==0 and s['st_size']==len(raw)==23,'complete Expected fmt symbol')
                need(not o.rels(s['st_shndx']),'fmt has no relocations');formats.append(raw)
            if s['st_info']['type']=='STT_OBJECT' and '8EXPECTED' in s.name:
                raw=o.e.get_section(s['st_shndx']).data();rr=o.rels(s['st_shndx'])
                need(s['st_size']==len(raw)==16 and s['st_value']==0,'complete expected object')
                need(len(rr)==1 and rr[0][:3]==(0,1,0),'expected string relocation')
                string=rr[0][3];text=o.e.get_section(string['st_shndx']).data()
                need(string['st_value']==0 and len(text)==33 and string['st_info']['type']=='STT_SECTION','complete referenced text section')
                descs.append((raw,text))
        for idx,sec in enumerate(o.e.iter_sections()):
            if sec['sh_type']!='SHT_PROGBITS' or sec.data_size!=32:continue
            rr=o.rels(idx)
            if len(rr)==1 and rr[0][:3]==(24,1,0) and '$RF$str$u20$as$u20$serde_core..de..Expected' in rr[0][3].name:
                syms=[s for s in o.syms.iter_symbols() if s['st_shndx']==idx and s['st_info']['type']=='STT_OBJECT']
                if not any(s['st_value']==0 and s['st_size']==32 for s in syms):continue # select a sized object, not a section-only duplicate
                vtables.append(sec.data())
    need(len(set(formats))==len(set(descs))==len(set(vtables))==1,'unique compiler witnesses')
    fmt=formats[0];desc,text=descs[0];vt=vtables[0]
    need(desc==struct.pack('<QQ',0,33) and vt==struct.pack('<QQQQ',0,16,8,0),'compiler object layouts')
    return dict(fmt=fmt.hex(),descriptor=desc.hex(),text=text.hex(),vtable=vt.hex(),relocations={'descriptor':[[0,1,0]],'vtable':[[24,1,0]]})
class Proof:
    def __init__(self):
        self.binary=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(self.binary)==SHA,'target digest')
        self.sections=elf_index.sections(self.binary);_,fs=fde_extents.eh_frame_records(self.binary,self.sections);self.fdes={f['start']:f for f in fs}
        e=ELFFile(io.BytesIO(self.binary));self.rels={}
        for r in e.get_section_by_name('.rela.dyn').iter_relocations():self.rels[r['r_offset']]=(r['r_info_type'],r['r_info_sym'],r['r_addend'])
        self.md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);self.md.detail=True
        self.mutation=None;self.reloc_mutation=None
    def read(self,a,n):
        ss=[s for s in self.sections if s['flags']&2 and s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
        need(len(ss)==1,'file-backed allocated extent');s=ss[0];o=s['offset']+a-s['address'];b=bytearray(self.binary[o:o+n])
        if self.mutation and a<=self.mutation<a+n:b[self.mutation-a]^=1
        return bytes(b)
    def rel(self,a):
        need(a in self.rels,'required dynamic relocation');kind,sym,dest=self.rels[a]
        need((kind,sym)==(8,0),'RELATIVE symbol-zero pointer')
        return dest+(1 if a==self.reloc_mutation else 0)
    def decode(self,a,n):
        need(a in self.fdes and self.fdes[a]['end']==a+n,'actual FDE extent')
        ii=list(self.md.disasm(self.read(a,n),a));need(sum(i.size for i in ii)==n,'complete linear decode')
        by={i.address:i for i in ii};edges=[]
        for i in ii:
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                dest=i.operands[0].imm;need(dest in by,'direct CFG instruction boundary');edges.append([i.address-a,dest-a])
        return by,edges
    def seq(self,by,a,wants):
        for want in wants:
            need(a in by,'asserted instruction boundary');i=by[a];got=(i.mnemonic+' '+i.op_str).strip();need(got==want,f'{a:#x}: {got} != {want}')
            self.selected[a]=[hex(a),i.bytes.hex(),got];a+=i.size
        return a
    def rip(self,i):
        op=next(o for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP)
        self.selected[i.address]=[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip()]
        return i.address+i.size+op.mem.disp
    def inspect(self,source):
        self.selected={};records=[];objects={};fmtbytes=bytes.fromhex(source['fmt'])
        for base,wrapper in zip(BASES,WRAPPERS):
            by,edges=self.decode(base,7037);desc=self.rip(by[base+GROUPS[0]]);vt=self.rip(by[base+GROUPS[0]+7])
            need(self.read(desc,16).hex()==source['descriptor'],'complete descriptor bytes')
            need(self.read(vt,32).hex()==source['vtable'],'complete vtable bytes')
            need([a-desc for a in self.rels if desc<=a<desc+16]==[0],'descriptor relocation domain')
            need([a-vt for a in self.rels if vt<=a<vt+32]==[24],'vtable relocation domain')
            text=self.rel(desc);fmt=self.rel(vt+24)
            need(self.read(text,33).hex()==source['text'],'complete text bytes')
            need(self.read(fmt,23)==fmtbytes,'complete source-backed fmt bytes')
            fb,fe=self.decode(fmt,23)
            for i in fb.values():self.selected[i.address]=[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip()]
            # Every length 0..4 uses the same complete descriptor and vtable.
            paths=[]
            for count,off in enumerate(GROUPS):
                need(self.rip(by[base+off])==desc and self.rip(by[base+off+7])==vt,'sequence expectation ownership')
                wants=['mov rdi, rsp','xor esi, esi' if count==0 else f'mov esi, {count}']
                end=self.seq(by,base+off+14,wants)
                if count<4:self.seq(by,end,[f'jmp {base+0x19cd:#x}'])
                paths.append(dict(count=count,entry=hex(base+off)))
            error_call=by[base+0x19cd];need(error_call.mnemonic=='call' and error_call.operands[0].type==X86_OP_IMM,'direct invalid length call')
            self.seq(by,base+0x19cd,[f'call {error_call.operands[0].imm:#x}'])
            for off,cmp,count in [(0x175,'test ebp, ebp',0),(0x1407,'cmp ebp, 1',1),(0x15ed,'cmp ebp, 2',2),(0x1628,'cmp ebp, 3',3),(0x1781,'cmp ebp, 4',4)]:
                self.seq(by,base+off,[cmp,f'je {base+GROUPS[count]:#x}'])
            # Map field ordinal two is the event arm; duplicate uses the literal e.
            table=self.rip(by[base+0x288]);arms=struct.unpack('<6i',self.read(table,24));need(table+arms[2]==base+0x3ab,'field ordinal two ownership')
            self.seq(by,base+0x3ab,['cmp r13b, 6',f'jne {base+0x1a1b:#x}','mov rsi, rbp','mov rdi, rsp',f'call {wrapper:#x}',
                'movzx eax, byte ptr [rsp]','movzx r13d, byte ptr [rsp + 1]','cmp al, 9',f'je {base+0x1cc:#x}',f'jmp {base+0x123f:#x}'])
            duplicate=self.rip(by[base+0x1a1b]);need(self.read(duplicate,1)==b'e','event duplicate name')
            self.seq(by,base+0x1a22,['mov qword ptr [rsp + 0x50], rax','mov qword ptr [rsp + 0x58], 1'])
            # Sequence element two: pass reader, inspect tag, transfer variant byte.
            self.seq(by,base+0x15f6,['lea rdi, [rsp + 0xd8]','mov rsi, r14',f'call {wrapper:#x}',
                'movzx eax, byte ptr [rsp + 0xd8]','movzx edi, byte ptr [rsp + 0xd9]','cmp al, 9',f'jne {base+0x16a9:#x}',
                'cmp dil, 6',f'je {base+0x16de:#x}','cmp ebp, 3',f'je {base+0x1709:#x}'])
            f=self.fdes[base]
            records.append(dict(start=hex(base),end=hex(f['end']),fde=hex(f['fde']),lsda=hex(f['lsda']),body_sha256=sha(self.read(base,7037)),
                instructions=len(by),direct_edges=len(edges),direct_edges_sha256=sha(json.dumps(edges).encode()),wrapper=hex(wrapper),
                calls=[hex(base+0x3bb),hex(base+0x1601)],field_table=hex(table),field_table_raw=self.read(table,24).hex(),
                descriptor=hex(desc),vtable=hex(vt),invalid_length=hex(error_call.operands[0].imm),short_sequence_paths=paths))
            for a,n,role in [(desc,16,'expected str'),(text,33,'expected text'),(vt,32,'Expected vtable'),(fmt,23,'Expected::fmt')]:
                objects[a]=dict(va=hex(a),length=n,role=role,raw=self.read(a,n).hex(),relocations=[[hex(k),*self.rels[k]] for k in self.rels if a<=k<a+n])
        return dict(readers=records,objects=list(objects.values())), '\n'.join('\t'.join(self.selected[k]) for k in sorted(self.selected))+'\n'
def main():
    for path,digest in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():need(sha((ROOT/path).read_bytes())==digest,'input digest: '+path)
    work=ROOT/'work/worker31-round7';work.mkdir(parents=True,exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix='replay-',dir=work))
    sources=[build(out/'a',True),build(out/'b',False)];need(sources[0]==sources[1],'two fresh builds agree')
    proof=Proof();obs,selected=proof.inspect(sources[0]);obs['source']=sources[0];obs['target_sha256']=SHA
    # Corrupt every compared data/code byte separately, after artifact authentication.
    byte_controls=0
    for obj in obs['objects']:
        a=int(obj['va'],16)
        for k in range(obj['length']):
            proof.mutation=a+k
            try:proof.inspect(sources[0])
            except (ValueError,StopIteration,KeyError):byte_controls+=1
            else:raise AssertionError(f'accepted mutation {a+k:#x}')
    proof.mutation=None;rel_controls=0
    for obj in obs['objects']:
        for a,*_ in obj['relocations']:
            proof.reloc_mutation=int(a,16)
            try:proof.inspect(sources[0])
            except (ValueError,StopIteration,KeyError):rel_controls+=1
            else:raise AssertionError(f'accepted relocation mutation {a}')
    proof.reloc_mutation=None
    # Branch, argument, duplicate sentinel and event-call corruption controls.
    code_controls=0
    for b in BASES:
        for off in [0x176,0x1409,0x15ef,0x162a,0x1783,0x1233,0x1561,0x16f2,0x171d,0x19cb,0x3ae,0x3bc,0x1602,0x1617]:
            proof.mutation=b+off
            try:proof.inspect(sources[0])
            except (ValueError,StopIteration,KeyError):code_controls+=1
            else:raise AssertionError(f'accepted code mutation {b+off:#x}')
    proof.mutation=None;obs['controls']=dict(bytes=byte_controls,relocations=rel_controls,code=code_controls)
    encoded=json.dumps(obs,indent=2)+'\n'
    if '--record' in sys.argv:(P/'observations.json').write_text(encoded, encoding="utf-8");(P/'selected.tsv').write_text(selected, encoding="utf-8")
    else:
        need((P/'observations.json').read_text(encoding="utf-8")==encoded,'exact observations replay')
        need((P/'selected.tsv').read_text(encoding="utf-8")==selected,'exact instruction replay')
    print('PASS: two fresh Rust builds; 2 source tests; 3 readers; 6 event calls; 15 short-sequence paths')
    print(f"PASS: {len(obs['objects'])} distinct complete code/data objects; controls {obs['controls']}")
    print('Source tests execute authored code only; target inspection is static. No full reader/bridge identity claim.')
    print('Build logs:',out.relative_to(ROOT))
if __name__=='__main__':main()
