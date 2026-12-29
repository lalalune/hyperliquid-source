#!/usr/bin/env python3
"""MIT. Static target checks plus execution of independently compiled Rust only."""
import hashlib, io, json, os, pathlib, re, struct, subprocess, sys, tempfile
import capstone
import elftools
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(b):return hashlib.sha256(b).hexdigest()
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert digest(raw)==SHA
elf=ELFFile(io.BytesIO(raw))
_,rows,_=fde_extents(raw)
fdes={r['start']:r for r in rows if r['section']=='.text'}
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
def read(a,n):
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
            off=s['sh_offset']+a-s['sh_addr'];return raw[off:off+n]
    raise AssertionError(hex(a))
def body(a):return read(a,fdes[a]['end']-a)
def instructions(a):
    b=body(a);ins=list(cs.disasm(b,a));assert sum(i.size for i in ins)==len(b)
    addrs={i.address for i in ins}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86.X86_OP_IMM:
            d=i.operands[0].imm
            if a<=d<fdes[a]['end']:assert d in addrs
    return ins
rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
assert fdes[0x150d640]['end']==0x150d941
assert rel[0x64e0b88]==0x150d640 and rel[0x64e0b90]==0x5c4dab0
# Branch and payload sites selected from original instructions, independently of compiler output.
expected={
0x150d658:'jb 0x150d85c',0x150d679:'jb 0x150d85c',
0x150d690:'jle 0x150d846',0x150d6a6:'jne 0x150d895',0x150d72f:'jl 0x150d846',
0x150d7a2:'mov rbp, qword ptr [rip + 0x4fd33e7]',0x150d7b6:'call rbp',
0x150d7bc:'cmp eax, 3',0x150d7e0:'cmp eax, 2',0x150d7f1:'cmp r13, 0x14',
0x150d801:'call qword ptr [rip + 0x4fd3389]',0x150d80c:'jne 0x150d83c',
0x150d83c:'mov eax, 1',0x150d852:'call 0x14cbe40',0x150d8e0:'call 0x14cbdd0',
0x150d91b:'lea rdi, [rsp + 0x38]',0x150d920:'call 0x14ccab0',
0x150d925:'mov qword ptr [rbx + 8], rax',0x150d929:'mov byte ptr [rbx], 1',
0x14ccace:'call 0x14cc440',
0x14cc445:'lea rax, [rip + 0x4f2dfbc]',
0x14cc488:'mov qword ptr [rax + 0x40], rcx',
0x14cc49b:'movups xmm3, xmmword ptr [rsp + 0x38]',
0x14cc4a0:'movups xmmword ptr [rax + 0x30], xmm3',
0x14cb5c0:'lea rax, [rdi + 0x38]',0x14cb5c4:'lea rdx, [rip + 0x4f2e125]',0x14cc46b:'movups xmm0, xmmword ptr [rdi]',
0x14cc46e:'movups xmmword ptr [rsp + 0x40], xmm0',
0x5c4de10:'call 0x5c4d920',0x5c4de21:'mov dword ptr [r15], 0',
0x5c4de28:'mov dword ptr [r15 + 4], edx',0x5c4de2c:'mov qword ptr [r15 + 8], rbx'}
selected=[]
for a in [0x150d640,0x14ccab0,0x14cc440,0x5c4dab0,0x5c4d920,0x2c36330,0x14cb5c0,0x5c4d9b0,0x5c4da30]:
    for i in instructions(a):
        if i.address in expected:
            assert f'{i.mnemonic} {i.op_str}'==expected[i.address]
            selected.append({'va':hex(i.address),'bytes':i.bytes.hex(),'asm':f'{i.mnemonic} {i.op_str}'.rstrip()})
assert len(selected)==len(expected)
# The actual caller invokes this reader twice, before testing result byte one.
caller={i.address:i for i in instructions(0x2c36330)}
for a in [0x2c3636d,0x2c363ce]:
    i=caller[a];assert i.mnemonic=='call' and i.address+i.size+i.operands[0].mem.disp==0x64e0b88
    selected.append({'va':hex(a),'bytes':i.bytes.hex(),'asm':f'{i.mnemonic} {i.op_str}'.rstrip()})
for a,s in [(0x465c38,'invalid Address'),(0x465c47,"leading characters of Address string must be '0'"),(0x465c77,'string too short to be Address')]:
    assert read(a,len(s))==s.encode()
# Constructor table +8 returns the 16-byte payload and its concrete Error table.
assert rel[0x63fa410]==0x14cb5c0
assert read(0x63f96f0,24)==struct.pack('<QQQ',0,16,8)
assert rel[0x63f9708]==0x5c4d9b0 and rel[0x63f9710]==0x5c4da30
error_table={'object_table':hex(0x63fa408),'accessor_slot':hex(0x63fa410),
 'accessor':hex(rel[0x63fa410]),'payload_offset':56,'payload_table':hex(0x63f96f0),
 'header_bytes':read(0x63f96f0,24).hex(),
 'format_slots':{hex(a):hex(rel[a]) for a in [0x63f9708,0x63f9710]}}
def check_error_slots(slots):
    for a,want in [(0x63fa410,0x14cb5c0),(0x63f9708,0x5c4d9b0),(0x63f9710,0x5c4da30)]:
        assert slots[a]==want
check_error_slots(rel)
for a in [0x63fa410,0x63f9708,0x63f9710]:
    changed=dict(rel);changed[a]+=1
    try:check_error_slots(changed)
    except AssertionError:pass
    else:raise AssertionError('changed error table accepted')
    check_error_slots(rel)
# Each selected predicate rejects a local byte mutation, without relying on whole-file hash.
for row in selected:
    original=bytes.fromhex(row['bytes']);mut=b"\xcc"+original[1:]
    ins=list(cs.disasm(mut,int(row['va'],16)))
    assert not (len(ins)==1 and f'{ins[0].mnemonic} {ins[0].op_str}'==row['asm'])
for delta in [-1,1]:assert 0x150d640+delta not in fdes
(ROOT/'work').mkdir(exist_ok=True)
work=pathlib.Path(tempfile.mkdtemp(prefix='address-errors-115-',dir=ROOT/'work'))
env=dict(os.environ,CARGO_BUILD_JOBS='2')
def build(manifest,out,save=True):
    cmd=['cargo','+1.95.0','rustc','--offline','--locked','--release','--manifest-path',str(manifest),'--bin','compare','--','--emit=obj,link']
    if save:cmd+=['-C','save-temps']
    with (out.parent/(out.name+'.log')).open('w') as log:
        subprocess.run(cmd,cwd=ROOT,env=dict(env,CARGO_TARGET_DIR=str(out)),stdout=log,stderr=subprocess.STDOUT,check=True)
    return out/'release/compare'
def extract(out,needle):
    found=[]
    for p in (out/'release/deps').glob('*.rcgu.o'):
        e=ELFFile(io.BytesIO(p.read_bytes()));sy=e.get_section_by_name('.symtab')
        if sy is None:continue
        for s in sy.iter_symbols():
            if s['st_size'] and needle(s.name):
                sec=e.get_section(s['st_shndx']);start=s['st_value'];n=s['st_size'];b=sec.data()[start:start+n]
                rs=[]
                for rsec in e.iter_sections():
                    if rsec['sh_type']=='SHT_RELA' and rsec['sh_info']==s['st_shndx']:
                        for r in rsec.iter_relocations():
                            off=r['r_offset']-start
                            if 0<=off<n:
                                assert r['r_info_type'] in [2,4,9,41,42]
                                sym=sy.get_symbol(r['r_info_sym']);name=sym.name
                                if not name and isinstance(sym['st_shndx'],int):name=e.get_section(sym['st_shndx']).name
                                rs.append({'offset':off,'width':4,'type':r['r_info_type'],'addend':r['r_addend'],'symbol':name})
                found.append((b,rs))
    assert len(found)==1,(len(found),needle)
    return found[0]
results=[];built=[]
for name in ['a','b']:
    out=work/name;exe=build(P/'Cargo.toml',out)
    stdout=subprocess.check_output([str(exe)],text=True).strip();print(stdout)
    parser,pr=extract(out,lambda n:n=='parser')
    iterator,ir=extract(out,lambda n:'FromHexIter' in n and '4next' in n)
    codepoint,cr=extract(out,lambda n:'str11validations15next_code_point' in n)
    assert not cr and codepoint==body(0x5c4d920) and len(codepoint)==140
    bad=bytearray(codepoint);bad[-1]^=1;assert bytes(bad)!=body(0x5c4d920)
    target=body(0x5c4dab0);assert len(iterator)==len(target)==953
    destinations=[0x5c4d920,0x64c1cd8,0x64df830,0x64c1ca8,0x64df520,0x64c1cc0,0x64df670]
    assert len(ir)==len(destinations)
    for r,dest in zip(ir,destinations):
        actual=0x5c4dab0+r['offset']+4+struct.unpack_from('<i',target,r['offset'])[0]
        assert actual==dest
        r['observed_target_destination']=hex(actual)
    mask={j for r in ir for j in range(r['offset'],r['offset']+4)}
    assert all(x==y for j,(x,y) in enumerate(zip(iterator,target)) if j not in mask)
    # Corrupt a non-relocation opcode and a relocation-free output field.
    for at in [0,0x37b]:
        assert at not in mask
        bad=bytearray(iterator);bad[at]^=1
        assert any(x!=y for j,(x,y) in enumerate(zip(bad,target)) if j not in mask)
    formatters={}
    for trait,va in [('Debug',0x5c4d9b0),('Display',0x5c4da30)]:
        fmt,fr=extract(out,lambda n:'FromHexError' in n and ('fmt..'+trait) in n and '3fmt' in n)
        fb=body(va);assert len(fmt)==len(fb)==124
        fm={j for r in fr for j in range(r['offset'],r['offset']+r['width'])}
        assert all(x==y for j,(x,y) in enumerate(zip(fmt,fb)) if j not in fm)
        for r in fr:
            r['observed_target_destination']=hex(va+r['offset']+4+struct.unpack_from('<i',fb,r['offset'])[0])
        formatters[trait]={'start':hex(va),'bytes':124,'source_sha256':digest(fmt),
            'target_sha256':digest(fb),'raw_equal':sum(x==y for x,y in zip(fmt,fb)),
            'outside_relocations_equal':124-len(fm),'object_relocations':fr}
    results.append({'error_formatters':formatters,'codepoint':{'bytes':140,'raw_equal':140,'sha256':digest(codepoint),'object_relocations':cr},'parser':{'source_bytes':len(parser),'target_bytes':len(body(0x150d640)),
        'source_sha256':digest(parser),'target_sha256':digest(body(0x150d640)),
        'comparison':'extent-mismatch; no aligned-byte credit','object_relocations':pr},
        'iterator':{'bytes':953,'raw_equal':sum(x==y for x,y in zip(iterator,target)),
        'outside_relocations_equal':953-len(mask),'source_sha256':digest(iterator),
        'target_sha256':digest(target),'object_relocations':ir},'test_output':stdout})
    built.append((parser,iterator,codepoint))
assert built[0]==built[1],'two fresh builds differ'
# Compiled-source controls preserve successful compilation and must fail comparison.
mutations={
 'prefix':lambda s:s.replace('strip_prefix("0x")','strip_prefix("0X")',1),
 'padding':lambda s:s.replace("c == '0'","c == '1'"),
 'erase_hex_type':lambda s:s.replace('it.next().ok_or(FromHexError::InvalidHexLength)??',
     'it.next().ok_or(FromHexError::InvalidHexLength)?.map_err(|e|anyhow::Error::msg(e.to_string()))?')}
for name,change in mutations.items():
    d=work/name;d.mkdir();source=(P/'parser.rs').read_text(encoding="utf-8");changed=change(source);assert source!=changed
    (d/'parser.rs').write_text(changed, encoding="utf-8");(d/'compare.rs').write_bytes((P/'compare.rs').read_bytes())
    manifest=(P/'Cargo.toml').read_text(encoding="utf-8").replace('../../../src/node115-base/vendor/anyhow-1.0.86',str(ROOT/'src/node115-base/vendor/anyhow-1.0.86'))
    (d/'Cargo.toml').write_text(manifest, encoding="utf-8");(d/'Cargo.lock').write_bytes((P/'Cargo.lock').read_bytes())
    exe=build(d/'Cargo.toml',work/(name+'-build'),False)
    run=subprocess.run([str(exe)],capture_output=True,text=True)
    assert run.returncode!=0 and ('panicked at' in run.stderr),name
    print('compiled mutation rejected:',name)
obs={'target_sha256':SHA,'tools':{'capstone':capstone.__version__,'pyelftools':elftools.__version__,'rustc':subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),'cargo':subprocess.check_output(['cargo','+1.95.0','--version'],text=True).strip()},
 'functions':{hex(a):{'end':hex(fdes[a]['end']),'fde':hex(fdes[a]['fde']),'lsda':fdes[a]['lsda'],'file_offset':hex(next(s['sh_offset']+a-s['sh_addr'] for s in elf.iter_sections() if s['sh_addr']<=a<s['sh_addr']+s['sh_size'])),'sha256':digest(body(a))} for a in [0x150d640,0x14ccab0,0x14cc440,0x5c4dab0,0x5c4d920,0x2c36330,0x14cb5c0,0x5c4d9b0,0x5c4da30]},
 'error_payload_table':error_table,'selected_original_instructions':selected,'build_comparison':results[0],
 'negative_controls':{'instruction_predicates':len(selected),'FDE_start':2,'error_table_entries':3,'iterator_body':2,'codepoint_body':1,'compiled_source':len(mutations)}}
if '--record' in sys.argv:(P/'observations.json').write_text(json.dumps(obs,indent=2)+'\n', encoding="utf-8")
else:
    # Rust symbol crate hashes can change with checkout identity; retain raw names
    # in the authored record, compare their non-hash identity on replay.
    def stable(x):return re.sub(r'h[0-9a-f]{16}E', 'hHASH E', json.dumps(x,sort_keys=True))
    assert stable(obs)==stable(json.loads((P/'observations.json').read_text(encoding="utf-8"))),'recorded evidence differs'
print(json.dumps({'target_executed':False,'two_fresh_builds_identical':True,
 'parser_comparison':obs['build_comparison']['parser']['comparison'],
 'codepoint_raw_equal_bytes':140,'iterator_comparison_bytes':953,'controls':obs['negative_controls']},sort_keys=True))
