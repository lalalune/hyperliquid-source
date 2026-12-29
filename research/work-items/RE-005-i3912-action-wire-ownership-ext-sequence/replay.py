#!/usr/bin/env python3
"""MIT: static target checks and independent Rust tests. No target execution."""
import hashlib, importlib.util, io, json, os, pathlib, struct, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
import capstone
from capstone.x86_const import X86_OP_IMM
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
def need(v,m):
    if not v: raise ValueError(m)
def sha(b): return hashlib.sha256(b).hexdigest()
helper=ROOT/'research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/check.py'
spec=importlib.util.spec_from_file_location('envelope_image',helper)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
BOUNDS={0x4e2f7a0:0x4e2f943,0x47d01f0:0x47d0313,0x58732b0:0x5873323,0x4892290:0x489232a}
# Explicit contracts, checked independently of body hashes.
CONTRACTS={
0x4e2f7d0:('cmp','byte ptr [rsp + 0x4c], 2'),0x4e2f7e1:('call','0x47d01f0'),
0x4e2f7ef:('cmp','cl, 9'),0x4e2f7fc:('cmp','r14, 0x20'),
0x4e2f802:('cmp','byte ptr [rsp + 0x4c], 2'),0x4e2f85a:('call','0x47d01f0'),
0x4e2f868:('cmp','eax, 9'),0x4e2f87b:('mov','esi, 0x21'),
0x47d01f5:('movzx','eax, byte ptr [rsi + 0xc]'),0x47d01fd:('cmp','eax, 1'),
0x47d020c:('sub','r8, rdx'),0x47d020f:('jae','0x47d027f'),
0x47d0233:('movsx','rcx, byte ptr [r8]'),0x47d0242:('mov','byte ptr [rsi + 0xc], 1'),
0x47d0249:('js','0x47d02a7'),0x47d024e:('mov','byte ptr [rdi], 9'),
0x47d028f:('mov','byte ptr [rsi + 0xc], 2'),0x47d0299:('call','0x58732b0'),
0x47d0302:('call','0x4892290'),0x5873315:('call','0x4892290'),
0x489230d:('mov','byte ptr [rbx], 6')}
def collect(im):
    result={'target_sha256':module.DIGEST,'functions':[],'contracts':[]}
    decoded={}
    for a,b in BOUNDS.items():
        need(im.fdes.get(a)==b,'FDE extent')
        rows=im.insns(a,b);by={i.address:i for i in rows};decoded.update(by)
        branches=[];calls=[]
        for i in rows:
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
                need(i.operands[0].imm in by,'CFG destination')
                branches.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
            if i.mnemonic=='call':calls.append([hex(i.address),i.bytes.hex(),i.op_str])
        result['functions'].append({'start':hex(a),'end':hex(b),'file_offset':hex(im.offset(a,b-a)),
             'sha256':sha(im.read(a,b-a)),'instructions':len(rows),'branches':branches,'calls':calls})
    for a,want in CONTRACTS.items():
        i=decoded[a];need((i.mnemonic,i.op_str)==want,'instruction contract '+hex(a))
        result['contracts'].append([hex(a),i.bytes.hex(),i.mnemonic+' '+i.op_str])
    table=0x917708;targets=[table+d for d in struct.unpack('<7i',im.read(table,28))]
    need(all(t in decoded and 0x4e2f7a0<=t<0x4e2f943 for t in targets),'cleanup switch destinations')
    result['cleanup_switch']={'address':hex(table),'bytes':im.read(table,28).hex(),'targets':[hex(t) for t in targets]}
    # Bounded caller chain only. Excludes whole .text/global xref claims.
    edges=[(0x5472380,0x5472432,0x47aaa80),(0x47aaa80,0x47aac8f,0x4e2f7a0)]
    result['caller_edges']=[]
    for owner,site,target in edges:
        rows={i.address:i for i in im.insns(owner,im.fdes[owner])};i=rows[site]
        need(i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==target,'parent call')
        result['caller_edges'].append({'owner':hex(owner),'end':hex(im.fdes[owner]),'site':hex(site),'target':hex(target),'bytes':i.bytes.hex(),'owner_sha256':sha(im.read(owner,im.fdes[owner]-owner))})
    need(im.read(0x93ea98,9)==b'EvmTxHash','owner name')
    return result

def compiled(build):
    archive=build/'release/libaction_wire_ext_sequence_115.rlib'
    found=[]
    for name in subprocess.check_output(['ar','t',str(archive)],text=True).splitlines():
        if not name.endswith('.o'):continue
        e=ELFFile(io.BytesIO(subprocess.check_output(['ar','p',str(archive),name])))
        sy=e.get_section_by_name('.symtab')
        for s in sy.iter_symbols():
            if s.name!='extension_sequence':continue
            sec=e.get_section(s['st_shndx']);body=sec.data()[s['st_value']:s['st_value']+s['st_size']]
            rel=[]
            for rs in e.iter_sections():
                if rs['sh_type']=='SHT_RELA' and rs['sh_info']==s['st_shndx']:
                    for r in rs.iter_relocations():
                        sym=sy.get_symbol(r['r_info_sym'])
                        rel.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':sym.name})
            found.append({'source_bytes':len(body),'source_sha256':sha(body),'target_bytes':419,
                          'comparison':'extent-mismatch' if len(body)!=419 else 'not-established',
                          'relocations':rel,'aligned_byte_credit':0,'masks':[]})
    need(len(found)==1,'one source function');return found[0]

def main():
    record='--record' in sys.argv
    inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
    for p,h in inputs.items():need(sha((ROOT/p).read_bytes())==h,'input drift '+p)
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(raw)==module.DIGEST,'target digest')
    im=module.Image(raw);obs=collect(im)
    if record:(P/'observations.json').write_text(json.dumps(obs,indent=2)+'\n', encoding="utf-8")
    else:need(obs==json.loads((P/'observations.json').read_text(encoding="utf-8")),'retained observation drift')
    # Byte mutations bypass the whole-ELF digest gate and must alter the bounded proof.
    controls=0
    for a in CONTRACTS:
        offset=im.offset(a,1);changed=bytearray(raw);changed[offset]^=1;im.data=bytes(changed)
        try:
            try:got=collect(im)
            except (ValueError,KeyError):pass
            else:need(got!=obs,'accepted mutation')
        finally:im.data=raw
        controls+=1
    for a,b in BOUNDS.items():
        need(im.owner(a)==a and im.owner(b-1)==a and im.owner(b)!=a,'half-open ownership')
        for end in [b-1,b+1]:
            im.fdes[a]=end
            try:
                try:collect(im)
                except ValueError:pass
                else:raise ValueError('FDE mutation accepted')
            finally:im.fdes[a]=b
            controls+=1
    env=os.environ.copy();env['CARGO_NET_OFFLINE']='true';env['CARGO_BUILD_JOBS']='2'
    reports=[]
    for _ in range(2):
        with tempfile.TemporaryDirectory(prefix='ext-sequence-',dir=ROOT/'work') as d:
            build=pathlib.Path(d)
            cmd=['cargo','+1.95.0','build','--offline','--locked','--release','-j2','--manifest-path',str(P/'probe/Cargo.toml'),'--target-dir',d]
            subprocess.run(cmd,cwd=ROOT,env=env,check=True,stdout=subprocess.DEVNULL)
            reports.append(compiled(build))
            if len(reports)==1:
                subprocess.run([cmd[0],cmd[1],'test',*cmd[3:]],cwd=ROOT,env=env,check=True)
    need(reports[0]==reports[1],'two source builds differ')
    if record:(P/'comparison.json').write_text(json.dumps(reports[0],indent=2)+'\n', encoding="utf-8")
    else:need(reports[0]==json.loads((P/'comparison.json').read_text(encoding="utf-8")),'source comparison drift')
    print(json.dumps({'static_contracts':len(CONTRACTS),'controls_rejected':controls,'source_comparison':reports[0]['comparison'],'source_bytes':reports[0]['source_bytes'],'target_bytes':419,'target_executed':False}))
if __name__=='__main__':main()
