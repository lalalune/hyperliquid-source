#!/usr/bin/env python3
"""MIT. Static #115 caller/selector comparison; never loads executable code."""
import hashlib, io, json, struct, subprocess, sys
from pathlib import Path
import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
assert (ROOT / 'provenance/artifacts.json').is_file(), 'Run from repository root'
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert sha(node) == DIGEST, 'Wrong target'
elf = ELFFile(io.BytesIO(node))
sections = list(elf.iter_sections())
def read(va, size):
    for s in sections:
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+size <= s['sh_addr']+s['sh_size']:
            return node[s['sh_offset']+va-s['sh_addr']:s['sh_offset']+va-s['sh_addr']+size]
    raise AssertionError(hex(va))
rel = {r['r_offset']: (r['r_info_type'], r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
assert rel[0x64e1408] == (8, 0x2e7c100)
assert rel[0x64e1400] == (8, 0x2e4f8b0)
_, fdes, _ = fde_extents(node)
def owner(a):
    rows = [r for r in fdes if r['start'] <= a < r['end']]
    assert len(rows) == 1
    return rows[0]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
def decode(b,a):
    ins = list(md.disasm(b,a))
    assert sum(i.size for i in ins) == len(b), 'incomplete instruction decoding'
    return ins
def record(i):
    return {'address':hex(i.address), 'bytes':i.bytes.hex(), 'mnemonic':i.mnemonic, 'operands':i.op_str}
def body(a):
    r=owner(a); return decode(read(r['start'],r['end']-r['start']),r['start'])
T={i.address:i for i in body(0x2e7c100)}
assert owner(0x2e7c100)['end'] == 0x2e7d609
# Enumerate rel32 and RIP-indirect call/jump encodings, then validate candidates
# at instruction boundaries by decoding their complete enclosing FDE.
text=elf.get_section_by_name('.text'); tb=text.data(); base=text['sh_addr']
candidates=[]
for pattern,width in [(b'\xe8',5),(b'\xe9',5),(b'\xff\x15',6),(b'\xff\x25',6)]:
    pos=0
    while (pos:=tb.find(pattern,pos)) != -1:
        a=base+pos
        if pos+width <= len(tb):
            dest=a+width+struct.unpack_from('<i',tb,pos+width-4)[0]
            if dest == (0x2e7c100 if width==5 else 0x64e1408):
                ins={i.address:i for i in body(a)}
                assert a in ins and ins[a].size==width
                candidates.append(a)
        pos+=1
assert sorted(candidates)==[0x159dda5,0x1745f38,0x2a655c5]

# Two independent compiler invocations; object files only, no linked execution.
work=ROOT/'work/r6w19'; work.mkdir(parents=True,exist_ok=True)
cmd=['rustc','--edition=2021','--crate-name','override_probe','--crate-type=lib',
     '-C','opt-level=3','-C','overflow-checks=yes','-C','lto=thin','--emit=obj',str(HERE.relative_to(ROOT)/'selector.rs')]
objects=[]
for n in (1,2):
    out=work/f'selector-{n}.o'
    subprocess.run(cmd+['-o',str(out)],check=True)
    objects.append(out.read_bytes())
assert objects[0]==objects[1], 'Two-build object mismatch'
obj=ELFFile(io.BytesIO(objects[0])); src=obj.get_section_by_name('.text.select_override').data()
S={i.address:i for i in decode(src,0)}
rels=[]; symbols={}
for r in obj.get_section_by_name('.rela.text.select_override').iter_relocations():
    sym=obj.get_section(obj.get_section_by_name('.rela.text.select_override')['sh_link']).get_symbol(r['r_info_sym'])
    label=sym.name or obj.get_section(sym['st_shndx']).name
    rels.append({'offset':r['r_offset'],'kind':r['r_info_type'],'addend':r['r_addend'],'symbol':label})
    symbols[r['r_offset']]=sym

checks=[]
for name,ta,sa,op,td,sd in [
 ('disabled map',0x2e7c145,0x32,'jne',0x2e7cef6,0xbd5),
 ('empty pattern is a hit',0x2e7c3e7,0x1c1,'je',0x2e7ceb0,0x90),
 ('second matching key panics',0x2e7ceb6,0x93,'jne',0x2e7d3e7,0xbef),
 ('one-byte interior hit',0x2e7c414,0x1f3,'je',0x2e7ceb0,0x90),
 ('longer pattern skips entry',0x2e7c430,0x210,'jne',0x2e7c1e0,0xcc)]:
    def check(ins,at,dest):
        assert ins[at].mnemonic==op and ins[at].operands[0].imm==dest
    check(T,ta,td); check(S,sa,sd)
    checks.append({'meaning':name,'target':record(T[ta]),'compiler':record(S[sa])})
assert T[0x2e7ceb0].op_str=='qword ptr [rsp + 0x20], 0'
assert S[0x90].op_str=='r10, r10'
assert T[0x2e7ceb0].mnemonic=='cmp' and S[0x90].mnemonic=='test'
assert sum(i.mnemonic=='call' and i.op_str=='0x2e7c000' for i in T.values())==6
assert sum('simd_contains' in r['symbol'] for r in rels)==6
assert sum(i.mnemonic=='call' and i.op_str=='0x2e7d9e0' for i in T.values())==4
# Compare the actual emitted panic format, not prose descriptions of it.
fmt_sym=symbols[0xc4c]
fmt=obj.get_section(fmt_sym['st_shndx']).data()[fmt_sym['st_value']:fmt_sym['st_value']+fmt_sym['st_size']]
assert fmt == b'\x12two matching urls \xc0\x01 \xc0\x01 \xc0\0'
assert read(0x44be0e,len(fmt)) == fmt
pathptr=rel[0x645a110]; assert pathptr[0]==8
pathlen,line,col=struct.unpack('<QII',read(0x645a118,16))
path=read(pathptr[1],pathlen).decode()
assert (path,line,col)==('z_forks/hyper-fork/src/client/connect/http.rs',494,21)
# URI formatting visibly includes :// and ? format templates.
assert read(0x446fc7,6)==b'\xc0\x03://\0'
assert read(0x438eb0,4)==b'\x01?\xc0\0'
U={i.address:i for i in body(0x2e4f8b0)}
for a,d in [(0x2e4f8e9,0x446fc7),(0x2e4fa62,0x438eb0)]:
    i=U[a]; assert i.mnemonic=='lea' and i.address+i.size+i.operands[1].mem.disp==d

# Exact raw excerpts, with instruction boundaries derived from whole FDEs.
ranges=[(0x2e7c100,0x2e7c18e),(0x2e7c3bd,0x2e7c460),
 (0x2e7cea6,0x2e7cef6),(0x2e7d3e7,0x2e7d460),
 (0x159dceb,0x159ddab),(0x1745e55,0x1745f3e),(0x2a6550b,0x2a655cb),
 (0x2e4f8b0,0x2e4fa96)]
raw=[]
for lo,hi in ranges:
    ins=body(lo); selected=[i for i in ins if lo<=i.address<hi]
    assert selected[0].address==lo and selected[-1].address+selected[-1].size==hi
    raw.extend(record(i) for i in selected)
source_ranges=[(0x25,0x6a),(0x90,0xda),(0x197,0x228),(0xbef,0xc65)]
source_raw=[record(i) for lo,hi in source_ranges for i in S.values() if lo<=i.address<hi]

# Corruption controls operate on in-memory copies of selected instructions;
# they test decoded branch/call relationships independently of whole-file hash.
controls=[]
for label,ins,offset,expected in [
 ('target duplicate conditional inversion',T[0x2e7ceb6],1,'jne'),
 ('compiler duplicate conditional inversion',S[0x93],1,'jne')]:
    changed=bytearray(ins.bytes); changed[offset]^=1
    assert decode(changed,ins.address)[0].mnemonic != expected
    controls.append(label)
call=next(i for i in body(0x159dda5) if i.address==0x159dda5)
changed=bytearray(call.bytes); changed[2]^=1
bad=decode(changed,call.address)[0]
assert bad.address+bad.size+bad.operands[0].mem.disp != 0x64e1408
controls.append('caller slot displacement mutation')

bounds=[]
for a in [0x2e7c100,0x2e4f8b0,0x159dda5,0x1745f38,0x2a655c5,0x15aeae0,0x16f6f90,0x2b11c60]:
    r=owner(a); b=read(r['start'],r['end']-r['start'])
    bounds.append({'start':hex(r['start']),'end':hex(r['end']),'fde':hex(r['fde']),
                   'bytes':len(b),'sha256':sha(b)})
measure={'target_sha256':DIGEST,'coordinate_system':'ELF virtual addresses; compiler section offsets',
 'fde_extents':bounds,'caller_sites':[hex(a) for a in sorted(candidates)],
 'relocations':{hex(a):{'kind':rel[a][0],'addend':hex(rel[a][1])} for a in [0x64e1400,0x64e1408,0x645a110]},
 'panic':{'path':path,'line':line,'column':col,'format_hex':fmt.hex(),'compiler_format_equal':True},
 'control_comparison':checks,'simd_search_calls':{'target':6,'compiler':6},
 'remote_constructor_calls':4,'compiler_section_bytes':len(src),'compiler_section_sha256':sha(src),
 'compiler_object_sha256':sha(objects[0]),'two_build_objects_equal':True,
 'comparison_status':'unequal extent; semantic branch witnesses only; zero byte-coverage credit',
 'normalization_masks':[], 'compiler_relocations':rels,'negative_controls':controls,
 'tools':{'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),
          'capstone':capstone.__version__,'pyelftools':elftools.__version__,
          'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]},
 'compiler_command':cmd+['-o','work/r6w19/selector-{1,2}.o'],
 'target_execution':False}
files={'measurements.json':measure,'raw.json':{'target':raw,'compiler':source_raw}}
for name,value in files.items():
    p=HERE/name
    if '--record' in sys.argv: p.write_text(json.dumps(value,indent=2)+'\n', encoding="utf-8")
    else: assert json.loads(p.read_text(encoding="utf-8"))==value, f'{name} differs'
print('PASS: target identity, 8 FDE extents, 3 callers, 5 paired branch witnesses, emitted panic format, 2 object builds, 3 corruption controls')
print(f'UNMATCHED complete extents: target 5385 bytes; standalone Rust selector {len(src)} bytes. No byte credit.')
