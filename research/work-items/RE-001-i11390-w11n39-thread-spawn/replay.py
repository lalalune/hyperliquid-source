#!/usr/bin/env python3
"""Static target inspection and offline Rust boundary tests; no captured execution."""
import hashlib, io, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone, elftools
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A, N = 0x4e391b0, 161
EXPECTED = {
 A: (161, 'f61fc7acee0fd737279b1b017333fcb24a4aed554535250590c38287cba6f0ec'),
 0x5613a70: (1918, 'b477d0af755bbbda9ee410ad49499a02237628d3b2e78dfa4e2ec73ce566cff4'),
 0x4e509c0: (209, '9997ab936eef41fc354a9b5b14decf58d8e32ea1c9e4a2f536f92adc5f1bfc23'),
 0x1680c30: (82, '2d00fd36dc6102ab0738e08907482bb818bca6e76e32a5b941eabf431f20767a'),
 0x1680cab: (20, '7604c0d4f26a7d70e59c5dcb8a39928bfd7207a5d4439d91d8fb1e50be9846e7'),
 0x5ca5610: (6, 'c3b98d751eb1b16354e8f9f83d534dae9d93942955949e1c39817295e3070fc7'),
}
def sha(b): return hashlib.sha256(b).hexdigest()
def require(v, msg):
    if not v: raise ValueError(msg)
def reject(fn):
    try: fn()
    except (ValueError, KeyError): return
    raise AssertionError('corruption accepted')
def run(args): return subprocess.check_output(args, cwd=ROOT, text=True, stderr=subprocess.STDOUT)
raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
require(sha(raw) == SHA, 'target identity')
e = ELFFile(io.BytesIO(raw))
def at(a, n):
    off = next(e.address_offsets(a,n))
    return raw[off:off+n]
fdes = {r['start']:r for r in eh_frame_records(raw)[1]}
rr = {r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail = True
catalogue = json.loads((ROOT/'research/catalogue/byte-coverage.json').read_text(encoding="utf-8"))
labels = {r['start']:r for r in catalogue['windows']}
records = []
for a,(n,h) in EXPECTED.items():
    fde = fdes[a]
    require(fde['end']-a == n, 'FDE length')
    require(sha(at(a,n)) == h, 'callee body identity')
    if a in labels:
        require(labels[a]['target_body_sha256']==h, 'catalogue hash')
    records.append(dict(address=hex(a), length=n, sha256=h, fde=fde,
        prior_label=labels.get(a,{}).get('label'), prior_raw_equal=labels.get(a,{}).get('raw_equal')))
body = at(A,N)
def validate_body(b):
    require(len(b)==N and sha(b)==EXPECTED[A][1], 'entire caller body')
validate_body(body)
for i in range(N):
    for bit in range(8):
        bad=bytearray(body);bad[i]^=1<<bit;reject(lambda:validate_body(bad))
reject(lambda:validate_body(body[:-1]));reject(lambda:validate_body(body+b'\x90'))
ins=list(md.disasm(body,A))
require(sum(x.size for x in ins)==N, 'complete decode')
# Validate destinations independently of the pinned byte hash.
call_expect = {45:0x5613a70,126:0x1680c30,142:0x4e509c0,150:0x63f0a50,155:0x1680cab}
def check_calls(b, reloc):
    calls={}
    for x in md.disasm(b,A):
        if x.mnemonic!='call':continue
        dest=x.operands[0].imm if x.bytes[0]==0xe8 else reloc[x.address+x.size+x.disp]
        calls[x.address-A]=dest
    require(calls==call_expect, 'callee referents')
check_calls(body,rr)
for slot in [0x64df6a0,0x64df4c0]:
    bad=dict(rr);bad[slot]^=1;reject(lambda:check_calls(body,bad))
for off in [46,143,151]:
    bad=bytearray(body);bad[off]^=1;reject(lambda:check_calls(bad,rr))
# Panic Location and error Debug vtable, using actual RELATIVE relocations.
loc=0x649da88
pathlen,line,col=struct.unpack('<QII',at(loc+8,16))
path=at(rr[loc],pathlen).decode()
require(path=='/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/thread/functions.rs' and (line,col)==(131,29),'panic location')
require(at(0x9187b9,22)==b'failed to spawn thread','panic message')
vt=0x649db98
require((rr[vt],rr[vt+24])==(0x4e509c0,0x5ca5610),'error vtable functions')
require(struct.unpack('<QQ',at(vt+8,16))==(8,8),'error vtable layout')
# The Debug thunk and native resume PLT are resolved, not inferred by proximity.
thunk=at(0x5ca5610,6);require(thunk[:2]==b'\xff\x25','Debug thunk')
debug_slot=0x5ca5616+struct.unpack('<i',thunk[2:])[0]
require(rr[debug_slot]==0x5ca7ea0,'Error Debug destination')
plt=at(0x63f0a50,6);require(plt[:2]==b'\xff\x25','resume PLT')
plt_slot=0x63f0a56+struct.unpack('<i',plt[2:])[0]
plt_names=[]
for s in e.iter_sections():
    if s['sh_type']!='SHT_RELA':continue
    syms=e.get_section(s['sh_link'])
    for r in s.iter_relocations():
        if r['r_offset']==plt_slot:plt_names.append(syms.get_symbol(r['r_info_sym']).name)
require(plt_names==['_Unwind_Resume'],'resume symbol')
# Validate selected builder-family edges, while keeping its concrete type unknown.
builder_calls={}
for x in md.disasm(at(0x5613a70,1918),0x5613a70):
    if x.mnemonic=='call' and x.bytes[:2]==b'\xff\x15':
        builder_calls[x.address]=rr.get(x.address+x.size+x.disp)
require(builder_calls[0x5613bba]==0x5ca5760 and builder_calls[0x5613c45]==0x5c9ee90 and builder_calls[0x5613e33]==0x5c87b50,'thread builder family')
# Absence from all registered byte-window shards, not merely the main file.
registry=json.loads((ROOT/'research/byte-windows.json').read_text(encoding="utf-8")); windows=list(registry['windows'])
for p in registry['shards']:
    j=json.loads((ROOT/p).read_text(encoding="utf-8"));windows.extend(j['windows'] if isinstance(j,dict) else j)
require(not any(w['start']<A+N and A<w['end'] for w in windows),'already registered')
version=run(['rustc','+1.95.0','-Vv'])
require('59807616e1fa2540724bfbac14d7976d7e4a3860' in version,'compiler commit')
with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as temp:
    tmp=Path(temp); objects=[]
    cmd=['rustc','+1.95.0','-O','--crate-type=lib','--emit=obj',str(P/'model.rs')]
    for k in range(2):
        out=tmp/f'build{k}.o';run(cmd+['-o',str(out)]);objects.append(out.read_bytes())
    require(objects[0]==objects[1],'two-build object identity')
    o=ELFFile(io.BytesIO(objects[0]));s=o.get_section_by_name('.text.recovered'); candidate=s.data()
    rel=o.get_section_by_name('.rela.text.recovered');syms=o.get_section(rel['sh_link'])
    refs=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=syms.get_symbol(r['r_info_sym']).name, section=(o.get_section(syms.get_symbol(r['r_info_sym'])['st_shndx']).name if isinstance(syms.get_symbol(r['r_info_sym'])['st_shndx'],int) else None)) for r in rel.iter_relocations()]
    # Full extents retained. No slicing, padding, transplantation or byte credit.
    comparison=dict(target_length=N,candidate_length=len(candidate),target_sha256=sha(body),candidate_sha256=sha(candidate),
        candidate_hex=candidate.hex(),target_hex=body.hex(),candidate_instructions=[f'{x.address:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}' for x in md.disasm(candidate,0)],raw_equal=candidate==body,
        common_prefix_extent=min(N,len(candidate)),raw_differing_offsets=[i for i,(x,y) in enumerate(zip(candidate,body)) if x!=y],
        extent_mismatch=len(candidate)!=N,relocations=refs,normalization='none; unequal extents are not aligned windows')
    require(candidate!=body,'unexpected equality needs review')
    # Compiler-generated data supports the modeled error/panic boundary.
    strings=b''.join(x.data() for x in o.iter_sections() if x.name.startswith('.rodata'))
    require(b'failed to spawn thread' in strings,'candidate diagnostic')
    test=tmp/'tests';run(['rustc','+1.95.0','-O','--test',str(P/'model.rs'),'-o',str(test)])
    tests=run([str(test),'--test-threads=1']);require('5 passed; 0 failed' in tests,'Rust tests')
    print(tests.strip())
    source=(P/'model.rs').read_text(encoding="utf-8")
    mutations={
        'wrong_default_hooks': ('builder_boundary(None, None, false,', 'builder_boundary(None, None, true,'),
        'wrong_success_word': ('Handle { owner, word1, word2 }', 'Handle { owner, word1: word2, word2: word1 }'),
        'wrong_panic_prefix': ('.expect("failed to spawn thread")', '.expect("wrong spawn prefix")'),
        'leaked_error': ('}.expect("failed to spawn thread")', '}.map_err(|e| { std::mem::forget(e); std::io::Error::from_raw_os_error(11) }).expect("failed to spawn thread")'),
    }
    semantic_controls={}
    for name,(old,new) in mutations.items():
        require(source.count(old)==1,'unambiguous mutation')
        mutant=tmp/'mutant.rs';mutant.write_text(source.replace(old,new), encoding="utf-8")
        exe=tmp/'mutant';run(['rustc','+1.95.0','-O','--test',str(mutant),'-o',str(exe)])
        result=subprocess.run([str(exe),'--test-threads=1'],cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        require(result.returncode==101 and 'FAILED' in result.stdout,'semantic mutation accepted')
        semantic_controls[name]=result.stdout
report=dict(task='RE-001 #11390 #3929',target_sha256=SHA,base='d448906aa8ddf1433cf75a57e8d4757c278f0a54',compiler=version.strip(),
 tools={'capstone':capstone.__version__,'pyelftools':elftools.__version__,'objdump':run(['objdump','--version']).splitlines()[0]},
 records=records,panic_location={'address':hex(loc),'path':path,'line':line,'column':col},
 calls={str(k):hex(v) for k,v in call_expect.items()},builder_type='thread lifecycle family; concrete type unresolved',
 controls={'caller_single_bit_mutations_rejected':N*8,'extent_mutations_rejected':2,'callee_referent_mutations_rejected':5},
 two_build_identical=True,comparison=comparison,semantic_mutation_tests=semantic_controls,
 instructions=[f'{x.address:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}' for x in ins],
 limits=['No target or builder execution','No whole-function byte equality','Opaque handle words and capture','Builder body and concrete closure types not reconstructed','No numerical credit or gate changes'])
print(json.dumps(report,indent=2))
