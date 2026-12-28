#!/usr/bin/env python3
"""Static target checks and native execution of independent Rust only."""
import hashlib, json, os, subprocess, sys, tempfile, io
from elftools.elf.elffile import ELFFile
WRITE = "--write" in sys.argv
from pathlib import Path
import capstone as cs
ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
if not __debug__: raise SystemExit('Assertions must be enabled')
os.chdir(ROOT)
for path,digest in json.loads((PACKET/'inputs.json').read_text(encoding="utf-8"))['files'].items():
    assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest, path
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = Path('artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == TARGET
secs = sections(data)
_, fdes = eh_frame_records(data, secs)
ranges = {f['start']: f['end'] for f in fdes}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64); md.detail = True

def body(a,b):
    s = next(s for s in secs if s['flags'] & 4 and s['address'] <= a < b <= s['address']+s['size'])
    off = s['offset']+a-s['address']
    return data[off:off+b-a]

start,end=0x3d51f40,0x3d520cb
assert ranges[start] == end
raw=body(start,end)
def cfg(buf):
    decoded={i.address:i for i in md.disasm(buf,start)}
    assert sum(i.size for i in decoded.values()) == end-start
    visited=set();pending=[start]
    while pending:
        pc=pending.pop()
        if pc in visited: continue
        assert pc in decoded, 'branch or fallthrough outside instruction boundaries'
        visited.add(pc);i=decoded[pc]
        if i.group(cs.CS_GRP_RET): continue
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            pending.append(i.operands[0].imm)
            if i.mnemonic=='jmp': continue
        pending.append(pc+i.size)
    assert visited == set(decoded)
    return decoded,visited
ins,seen=cfg(raw)
for bad in [raw[:-1],raw[:0x16]+bytes([raw[0x16]^1])+raw[0x17:]]:
    try:cfg(bad)
    except AssertionError:pass
    else:raise AssertionError('CFG corruption survived')
calls={a:i.operands[0].imm for a,i in ins.items() if i.mnemonic=='call'}
assert calls=={0x3d51fcc:0x43bd550,0x3d5204b:0x43bd550,0x3d52091:0x43bd910,0x3d520ba:0x43bd910}
# Byte anchors cover state accesses, committed marker, both request sizes,
# growth refusal, capacity updates, endian conversion and all return tags.
anchors={
0x3d51f4a:'488b1f',0x3d51f4d:'488b4710',0x3d51f67:'c60401ce',
0x3d51f76:'4c894f10',0x3d51f80:'4883fa03',0x3d51f86:'4883c105',
0x3d51f8a:'41be01000000',0x3d51f93:'7279',0x3d51f97:'488d1400',
0x3d51f9e:'480f47d1',0x3d51fa6:'41bf08000000',0x3d51fd1:'833c2401',
0x3d51fe0:'4c893b',0x3d51ff9:'0fce',0x3d51fff:'42893408',
0x3d52003:'4883471004',0x3d52008:'41be02000000',
0x3d5201e:'488d0c00',0x3d52026:'bb08000000',0x3d52056:'4531f6',
0x3d52067:'49891e'}
def validate_anchors(buf):
    for a,h in anchors.items(): assert buf[a-start:a-start+len(bytes.fromhex(h))]==bytes.fromhex(h)
validate_anchors(raw)
for a in anchors:
    bad=bytearray(raw);bad[a-start]^=1
    try: validate_anchors(bad)
    except AssertionError: pass
    else: raise AssertionError('undetected operand mutation')
xrefs={0x46abfa4:0x3d517e0,0x46abfde:0x3d517e0,0x3d51869:start}
for a,dest in xrefs.items():
    i=next(md.disasm(body(a,a+5),a));assert i.mnemonic=='call' and i.operands[0].imm==dest
assert ranges[0x46abec0]==0x46ac018 and ranges[0x3d517e0]==0x3d51a52
observations='\n'.join(f'{a:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for a,i in ins.items() if a in anchors)+'\n'
assert ranges[0x43bd550] == 0x43bd639
assert body(0x43bd56d,0x43bd580).hex() == '48b900000000000000804c29f94939ce0f97c1'
observations+='\n'.join(f'xref {a:#x} {body(a,a+5).hex()} -> {dest:#x}' for a,dest in xrefs.items())+'\n'
if WRITE: (PACKET/'observations.txt').write_text(observations, encoding="utf-8")
else: assert observations == (PACKET/'observations.txt').read_text(encoding="utf-8")

def expected(cap,n,fail,value):
    requests=[];current=cap;prefix=bytes([0xa5])*n
    if n==cap:
        new=max(8,2*cap);requests.append((cap,new))
        if fail==1:return 0,cap,requests,prefix
        current=new
    prefix+=b'\xce'
    if current < n+5:
        new=max(8,2*current,n+5);requests.append((current,new))
        if fail==len(requests):return 1,current,requests,prefix
        current=new
    return 2,current,requests,prefix+value.to_bytes(4,'big')

def check_output(output):
    count=0;statuses=[0,0,0]
    for line in output.splitlines():
        c,n,f,v,status,cap,trace,h=line.split('\t')
        c,n,f,v,status,cap=map(int,(c,n,f,v,status,cap))
        e,ec,et,eb=expected(c,n,f,v)
        assert (status,cap,trace,h)==(e,ec,','.join(f'{a}:{b}' for a,b in et),eb.hex())
        statuses[status]+=1;count+=1
    assert count==204530
    return count,statuses

source=PACKET/'candidate.rs'
probe=(PACKET/'probe.rs').read_text(encoding="utf-8")
work=ROOT/'work/w16-u32';work.mkdir(parents=True,exist_ok=True)
version=subprocess.check_output(['rustc','--version'],text=True).strip()
assert version.startswith('rustc 1.95.0 ')
with tempfile.TemporaryDirectory(prefix='u32-fallible-',dir=work) as temp:
    temp=Path(temp)
    def build_run(text,opt):
        (temp/'candidate.rs').write_text(text, encoding="utf-8")
        (temp/'probe.rs').write_text(probe, encoding="utf-8")
        subprocess.run(['rustc','--edition=2024','-C',f'opt-level={opt}','-C','overflow-checks=yes',str(temp/'probe.rs'),'-o',str(temp/'probe')],check=True)
        return subprocess.check_output([str(temp/'probe')],text=True)
    subprocess.run(['rustc','--edition=2024','--test',str(source),'-o',str(temp/'unit')],check=True)
    subprocess.run([str(temp/'unit')],check=True)
    original=source.read_text(encoding="utf-8")
    first=build_run(original,0);count,statuses=check_output(first)
    second=build_run(original,3);assert second==first
    sample='\n'.join(first.splitlines()[:8])+'\n'
    if WRITE: (PACKET/'cases.tsv').write_text(sample, encoding="utf-8")
    else: assert sample == (PACKET/'cases.tsv').read_text(encoding="utf-8")
    controls=[('marker','push(0xce)','push(0xcf)'),('endian','to_be_bytes()','to_le_bytes()'),('growth','max(8)','max(16)'),('failure','return WriteStatus::DataFailure','return WriteStatus::MarkerFailure'),('width','checked_add(4)','checked_add(3)')]
    for name,a,b in controls:
        assert a in original
        mutated=build_run(original.replace(a,b),3)
        try:check_output(mutated)
        except AssertionError:pass
        else:raise AssertionError('undetected source mutation '+name)
    (temp/'candidate.rs').write_text(original, encoding="utf-8")
    subprocess.run(['rustc','--edition=2024','-C','opt-level=3','-C','overflow-checks=yes','--crate-name','u32_fallible_probe','--emit=obj',str(temp/'probe.rs'),'-o',str(temp/'probe.o')],check=True)
    obj=ELFFile(io.BytesIO((temp/'probe.o').read_bytes()));syms=obj.get_section_by_name('.symtab')
    candidates=[s for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC' and 'write_u32' in s.name]
    assert len(candidates)==1
    sym=candidates[0];sec=obj.get_section(sym['st_shndx']);compiled=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    reloc=[]
    for rs in obj.iter_sections():
        if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
            table=obj.get_section(rs['sh_link'])
            for r in rs.iter_relocations():
                if sym['st_value']<=r['r_offset']<sym['st_value']+sym['st_size']:
                    symbol=table.get_symbol(r['r_info_sym'])
                    section=obj.get_section(symbol['st_shndx']).name if isinstance(symbol['st_shndx'],int) else None
                    destination=symbol['st_value']+r['r_addend']+4
                    referents=[s.name for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC' and s['st_shndx']==symbol['st_shndx'] and s['st_value']==destination]
                    reloc.append(dict(offset=r['r_offset']-sym['st_value'],type=r['r_info_type'],addend=r['r_addend'],symbol=symbol.name,section=section,section_function_referents=referents))
    comparison=dict(symbol=sym.name,compiler_size=len(compiled),compiler_sha256=hashlib.sha256(compiled).hexdigest(),target_size=len(raw),raw_equal=compiled==raw,masks=[],placed_relocations=0,relocations=reloc)
    if WRITE:(PACKET/'compiler-body.bin').write_bytes(compiled)
    else: assert (PACKET/'compiler-body.bin').read_bytes()==compiled
summary={'target':TARGET,'body_sha256':hashlib.sha256(raw).hexdigest(),'fde':[hex(start),hex(end)],'reachable_instructions':len(seen),'direct_calls':calls,'xrefs':xrefs,'cfg_controls_rejected':2,'static_mutations_rejected':len(anchors),'rust_cases_per_build':count,'status_counts':statuses,'rust_source_mutations_rejected':len(controls),'rustc':version,'capstone':cs.__version__,'compiler_comparison':comparison,'output_sha256':hashlib.sha256(first.encode()).hexdigest()}
encoded=json.dumps(summary,indent=2,sort_keys=True)+'\n'
if WRITE:(PACKET/'results.json').write_text(encoded, encoding="utf-8")
else:assert (PACKET/'results.json').read_text(encoding="utf-8")==encoded
print(json.dumps(summary,sort_keys=True))
