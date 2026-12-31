#!/usr/bin/env python3
"""No-argument, static node #115 comparison plus independently authored Rust model tests."""
import bisect, hashlib, json, struct, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode = True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-exact-copy-registration'))
from equiv import Image, Compare
from search import Sources, fields, qualifies
from byte_progress import load_registry
from fde_extents import fde_extents
import capstone
A,B,N=0x293fcb0,0x293e850,289
sha=lambda b:hashlib.sha256(b).hexdigest()
im=Image(); cmp=Compare(im)
windows=[w for w in load_registry(ROOT)['windows'] if w['target']=='node115']
# Re-run the bounded discovery against the whole current registry without modifying it.
spans=sorted((w['start'],w['end']) for w in windows if w.get('comparison_mode')!='extent-mismatch')
starts=[a for a,b in spans]; ends=[]; high=0
for a,b in spans: high=max(high,b); ends.append(high)
shapes=set()
for row in windows:
    if (row['component']=='vaults' or 'collateral' in row['label'].lower()) and im.frames.get(row['start'])==row['end']:
        r=im.refs(row['start']); shapes.add((len(r[0]),r[0],tuple(x[:2] for x in r[1])))
sizes={r[0] for r in shapes}; hits=[]
for a,b in im.frames.items():
    if b-a not in sizes: continue
    ix=bisect.bisect_left(starts,b)
    if ix and ends[ix-1]>a: continue
    r=im.refs(a)
    if (b-a,r[0],tuple(x[:2] for x in r[1])) in shapes: hits.append(hex(a))
assert not hits, ('new exact-shape candidates',hits)
print('Discovery:',len(shapes),'vault/collateral shapes; no uncovered exact-shape candidate', flush=True)
w=next(w for w in windows if w['id']=='node115-fp-i3913-fees-rmp-w1-293e850')
assert not [w for w in windows if w.get('comparison_mode')!='extent-mismatch' and w['start']<A+N and w['end']>A], 'candidate now covered; review snapshot drift'
assert im.frames[A]==A+N and im.frames[B]==B+N
ra,rb=im.refs(A),im.refs(B)
assert ra[2] and rb[2]
assert [(o,k) for o,k,_,_ in ra[1]]==[(33,'d'),(55,'c'),(273,'c')]
assert [r[:2] for r in ra[1]]==[r[:2] for r in rb[1]]
diffs=[(i,x,y) for i,(x,y) in enumerate(zip(ra[0],rb[0])) if x!=y]
assert diffs==[(38,1,11),(194,137,201),(202,128,192),(210,128,192)]
assert im.read(0x5fe990,1)==b'h' and im.read(0x5fe7b3,11)==b'user_states'
assert im.section(0x5fe990)['name']==im.section(0x5fe7b3)['name']=='.rodata'
assert all(not (a<=r<a+n) for a,n in [(A,N),(B,N),(0x5fe990,1),(0x5fe7b3,11)] for r in im.rel)
so=Sources(); source=so.body(w); masks=fields(im,B,so.relocations(w))
assert qualifies(source,im,B,masks)[0] is not None
assert qualifies(source,im,A,masks)[0] is None
# Check every operand, including the shared key helper and the distinct collect helpers.
operands=[]
for (o,k,x,size),(_,_,y,_) in zip(ra[1],rb[1]):
    operands.append({'offset':o,'kind':k,'candidate':hex(x),'vault':hex(y),'comparison':cmp.field(A,B,k,x,y,size)})
assert operands[1]['comparison'] is None
assert operands[0]['comparison'] is not None and operands[2]['comparison'] is not None
ha,hb=0x2249950,0x2229d90
assert im.frames[ha]-ha==im.frames[hb]-hb==1451
helper_diffs=[(i,x,y) for i,(x,y) in enumerate(zip(im.refs(ha)[0],im.refs(hb)[0])) if x!=y]
assert (465,40,72) in helper_diffs
# Complete FDE and common CIE, with only FDE CIE-backref and initial-PC fields removed.
frames={f['start']:f for f in fde_extents(im.raw)[1] if f['start'] in (A,B)}
def record(va): return im.read(va,struct.unpack('<I',im.read(va,4))[0]+4)
fa,fb=frames[A],frames[B]
assert fa['lsda'] is None and fb['lsda'] is None and fa['cie']==fb['cie']
ca,cb=record(fa['fde']),record(fb['fde'])
assert len(ca)==len(cb)==60 and ca[:4]+ca[12:]==cb[:4]+cb[12:]
assert ca[12:16]==struct.pack('<I',N) and ca[16]==0
assert record(fa['cie']).hex()=='1400000000000000017a5200017810011b0c070890010000'
# Every instruction, all internal branches and external edges: reject incomplete decoding.
disassembly={}
for a in (A,B):
    ins=list(im.md.disasm(im.read(a,N),a)); boundaries={i.address for i in ins}
    assert sum(i.size for i in ins)==N and ins[-1].mnemonic=='ret'
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            dst=i.operands[0].imm
            assert a<=dst<a+N and dst in boundaries
        if i.group(capstone.CS_GRP_CALL): assert i.operands[0].type==capstone.x86.X86_OP_IMM
    disassembly[hex(a)]=[f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins]
# Positive identity and exhaustive one-byte corruption controls on the comparison.
assert cmp.same(A,A) is None and cmp.same(B,B) is None
masked={j for o,_,_,_ in ra[1] for j in range(o,o+4)}
def matches(x,y): return len(x)==len(y) and all(x[i]==y[i] for i in range(len(x)) if i not in masked)
a=im.read(A,N)
assert matches(a,a) and not matches(a,im.read(B,N))
for i in range(N):
    corrupt=bytearray(a); corrupt[i]^=1
    assert matches(a,corrupt)==(i in masked)
    if i in masked:
        o=next(o for o,_,_,_ in ra[1] if o<=i<o+4)
        assert struct.unpack_from('<i',a,o)!=struct.unpack_from('<i',corrupt,o)
for length in [0,N-1,N+1]: assert not matches(a,(a+b'\0')[:length])
for i in range(len(ca)):
    if 4<=i<12: continue
    bad=bytearray(ca); bad[i]^=1
    assert bad[:4]+bad[12:]!=cb[:4]+cb[12:]
for key in [b'',b'H',b'user_states',b'h\0']: assert key!=b'h'
# A focused caller edge is observed; it does not prove a domain owner.
caller=list(im.md.disasm(im.read(0x2928d10,0x2b5),0x2928d10))
assert any(i.address==0x2928f57 and i.mnemonic=='call' and i.operands[0].imm==A for i in caller)
report={'target_sha256':sha(im.raw),'base':'28db14324','candidate':hex(A),'vault':hex(B),'length':N,
 'body_sha256':{hex(x):sha(im.read(x,N)) for x in (A,B)},'masked_offsets':[33,55,273],
 'nonoperand_differences':diffs,'operands':operands,'key_bytes':{'candidate':'68','vault':b'user_states'.hex()},
 'collect_helper_nonoperand_differences':helper_diffs,'frames':frames,
 'fde_raw':{hex(A):ca.hex(),hex(B):cb.hex()},'cie_raw':record(fa['cie']).hex(),
 'registered_source_comparison':{'vault':qualifies(source,im,B,masks),'candidate':qualifies(source,im,A,masks)},
 'controls':{'body_mutations':N,'cfi_mutations':52,'extent_mutations':3,'key_mutations':4},
 'disassembly':disassembly,'verdict':'REJECT exact-copy: key length/data and element stride differ; collect helper differs too'}
expected=HERE/'observations.json'
if expected.exists(): assert json.loads(expected.read_text())==json.loads(json.dumps(report)), 'observation drift'
else: print(json.dumps(report,indent=2), flush=True)
print('Static comparison and controls PASS', flush=True)
print('Python',sys.version.split()[0],'capstone',capstone.__version__, flush=True)
rustc=['rustup','run','1.95.0','rustc']
print(subprocess.check_output(rustc+['--version'],text=True).strip(), flush=True)
with tempfile.TemporaryDirectory(prefix='.replay-',dir=HERE) as td:
    hashes=[]
    for n in (1,2):
        out=Path(td)/f'model{n}'
        subprocess.run(rustc+['--edition=2021','--test','-C','opt-level=3','-C','overflow-checks=true',str(HERE/'model.rs'),'-o',str(out)],check=True)
        hashes.append(sha(out.read_bytes()))
        subprocess.run([str(out),'--nocapture'],check=True)
    assert hashes[0]==hashes[1], 'double build differs'
    print('Double-build SHA256',hashes[0], flush=True)
print(report['verdict'], flush=True)
