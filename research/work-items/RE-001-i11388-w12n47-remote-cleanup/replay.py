#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""No arguments required; run from the repository root. Target is data only."""
import hashlib, io, json, pathlib, re, struct, subprocess, sys, tempfile
import capstone
import elftools
from elftools.elf.elffile import ELFFile
if not __debug__: raise SystemExit('Assertions must remain enabled')
P = pathlib.Path(__file__).resolve().parent
ROOT = pathlib.Path.cwd()
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A, N, SLOT = 0x2e7bfc0, 52, 0x64df4a0
sha = lambda b: hashlib.sha256(b).hexdigest()
def run(args): return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)
target = ROOT / 'artifacts/node/115/hl-node'
data = target.read_bytes()
assert sha(data) == DIGEST, 'Target identity'
e = ELFFile(io.BytesIO(data))
def read(va,n):
    off = next(e.address_offsets(va,n)); return data[off:off+n]
rela = {r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail=True
def decode(b,a):
    ins=list(md.disasm(b,a)); assert sum(i.size for i in ins)==len(b); return ins
def listing(b,a): return [[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in decode(b,a)]
frames = run(['readelf','--debug-dump=frames',str(target)])
def frame(a,n):
    m=re.search(r'^.* FDE .*pc='+f'{a:016x}'+r'\.\.'+f'{a+n:016x}'+r'\n(?:  .*\n)*',frames,re.M)
    assert m, 'FDE extent'; return m.group()
body=read(A,N)
# Check real instruction boundaries of both constructor call sites.
caller=decode(read(0x2e7c100,5385),0x2e7c100)
ci={i.address:i for i in caller}
sites=[i.address for i in caller if i.mnemonic=='call' and i.op_str==hex(A)]
assert sites==[0x2e7d52e,0x2e7d54c]
for site in sites:
    idx=next(j for j,i in enumerate(caller) if i.address==site)
    assert caller[idx-1].mnemonic=='lea' and caller[idx-1].op_str=='rdi, [rsp + 0x278]'
# Same local initialized by private remote constructor, then cleaned on unwind.
ctor_calls=[i for i in caller if i.mnemonic=='call' and i.op_str=='0x2e7d9e0']
assert len(ctor_calls)==4
assert ci[0x2e7d1ae].mnemonic=='lea' and ci[0x2e7d1ae].op_str=='rdi, [rsp + 0x278]'
assert ci[0x2e7d1d4].op_str=='0x2e7d9e0'
# Fork Location and diagnostic are reached from this exact enclosing FDE.
loc=0x645a110
length,line,col=struct.unpack('<QII',read(loc+8,16))
path=read(rela[loc],length).decode()
assert path=='z_forks/hyper-fork/src/client/connect/http.rs' and (line,col)==(494,21)
assert ci[0x2e7d444].mnemonic=='lea'
def rip(i):
    mem=[o.mem for o in i.operands if o.type==capstone.CS_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP]
    assert len(mem)==1; return i.address+i.size+mem[0].disp
assert rip(ci[0x2e7d444])==0x44be0e
assert b'two matching urls' in read(0x44be0e,32)
assert any(i.mnemonic=='lea' and '[rip' in i.op_str and rip(i)==loc for i in caller)
# Full body comparison uses only real compiler relocations; slot checks are separate.
def compare(t,s,rels):
    assert len(t)==len(s)==N, 'full extents'
    assert rels==[(25,9,-4,'release_allocation'),(46,9,-4,'release_allocation')]
    for off,_,_,_ in rels:
        assert A+off+4+struct.unpack_from('<i',t,off)[0]==SLOT, 'helper slot'
    mask={i for off,_,_,_ in rels for i in range(off,off+4)}
    assert all(t[i]==s[i] for i in range(N) if i not in mask), 'nonrelocation bytes'
    return sorted(mask)
def reject(label,fn):
    try: fn()
    except (AssertionError,ValueError,struct.error): return label
    raise AssertionError('Control accepted: '+label)
with tempfile.TemporaryDirectory(prefix='w12n47-',dir=P) as tmp:
    tmp=pathlib.Path(tmp)
    objs=[]; flags=['--edition=2021','--crate-type=lib','-C','opt-level=3','-C','overflow-checks=yes','--emit=obj']
    for number in (1,2):
        out=tmp/f'build{number}.o'
        run(['rustc','+1.95.0',*flags,str(P/'cleanup.rs'),'-o',str(out)])
        objs.append(out.read_bytes())
    assert objs[0]==objs[1], 'two objects'
    o=ELFFile(io.BytesIO(objs[0])); sec=o.get_section_by_name('.text.remote_cleanup'); source=sec.data()
    rs=o.get_section_by_name('.rela.text.remote_cleanup'); symbols=o.get_section(rs['sh_link'])
    rels=[(r['r_offset'],r['r_info_type'],r['r_addend'],symbols.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
    mask=compare(body,source,rels)
    controls=[]
    for name,offset in [('zero_capacity_branch',11),('address_scale',20),('text_capacity_offset',31),('helper_displacement',25)]:
        corrupt=bytearray(body);corrupt[offset]^=1
        controls.append(reject(name,lambda:compare(corrupt,source,rels)))
    corrupt=bytearray(source);corrupt[20]^=1
    controls.append(reject('compiler_scale',lambda:compare(body,corrupt,rels)))
    controls.append(reject('truncated_body',lambda:compare(body[:-1],source,rels)))
    controls.append(reject('extended_body',lambda:compare(body+b'\xcc',source,rels)))
    exe=tmp/'tests'
    run(['rustc','+1.95.0','--edition=2021','--test','-C','opt-level=3','-C','overflow-checks=yes',str(P/'cleanup.rs'),'-o',str(exe)])
    testlog=run([str(exe),'--test-threads=1'])
    print(testlog.strip())
    result={
        'target_sha256':DIGEST,'function':hex(A),'extent':N,
        'file_offset':hex(next(e.address_offsets(A,N))),
        'target_hex':body.hex(),'source_hex':source.hex(),
        'target_sha256_body':sha(body),'source_sha256_body':sha(source),
        'source_object_sha256':sha(objs[0]),'two_objects_equal':True,
        'raw_equal_bytes':sum(x==y for x,y in zip(body,source)),
        'normalized_equal_bytes':N-len(mask),'mask_offsets':mask,
        'compiler_relocations':rels,'target_slot':hex(SLOT),'target_helper':hex(rela[SLOT]),
        'target_instructions':listing(body,A),'source_instructions':listing(source,0),
        'fde':frame(A,N),'caller_fde':frame(0x2e7c100,5385),
        'constructor_fde':frame(0x2e7d9e0,367),
        'caller_sha256':sha(read(0x2e7c100,5385)),
        'caller_cleanup':listing(read(0x2e7d516,0x3e),0x2e7d516),
        'constructor_stores':listing(read(0x2e7da95,0x3d),0x2e7da95),
        'constructor_calls':[[hex(i.address), [[hex(j.address), j.bytes.hex(), j.mnemonic, j.op_str] for j in caller[max(0,caller.index(i)-8):caller.index(i)+1]]] for i in ctor_calls],
        'location':{'va':hex(loc),'bytes':read(loc,24).hex(),'path_pointer':hex(rela[loc]),'path':path,'line':line,'column':col},
        'panic_template':read(0x44be0e,32).hex(),
        'controls_rejected':controls,'rust_boundary_cases':64,
        'rustc':run(['rustc','+1.95.0','-Vv']).strip(),
        'readelf':run(['readelf','--version']).splitlines()[0],
        'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__,
        'build_flags':flags,
    }
    # Canonicalize tuples so a default replay compares JSON values exactly.
    result=json.loads(json.dumps(result, sort_keys=True))
    expected=P/'observations.json'
    if sys.argv[1:]==['--record']: expected.write_text(json.dumps(result,indent=2, sort_keys=True)+'\n')
    else:
        assert not sys.argv[1:], 'Unknown option'
        assert result==json.loads(expected.read_text()), 'recorded evidence differs'
    print(json.dumps({k:result[k] for k in ['function','extent','raw_equal_bytes','normalized_equal_bytes','target_helper','controls_rejected','two_objects_equal']},indent=2, sort_keys=True))
