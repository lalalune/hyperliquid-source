"""Rebuild the large, unboxed owner reached from the ABCI restore path."""
from collections import Counter
from pathlib import Path
import json
import sys
sys.path.insert(0,'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target,refs,sha,uw,a,compare


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · The 0x42c8-byte ABCI restore owner', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'ELF VAs, exclusive ends. Reference 994067d175 and the', '[Locus drops](../RE-001-node115-locus-drops/). ABCI allocation,', 'rust-core dependency. Static analysis only. No gate requested.', '', '## Evidence', '', 'The [restore box destructor](../RE-009-node115-abci-restore-drop-helpers/)', 'at 0x3d13b10 calls 0x3d14c80 at 0x3d13b17. Its normal and unwind', 'paths both load 0x42c8 for deallocation. Relative slot 0x64e73a0', 'points to 0x3c13610. That caller requests 0x42c8 bytes, copies the', 'same count and calls 0x3d14c80 at 0x3c136ca on cleanup. These two', 'selected caller bodies are in [census.json](census.json).', 'The first call in the callee targets Locus drop 0x3d13b50.', '', 'The previously compared [smaller owner](../RE-002-node115-perpdex-owner-drop/)', 'at 0x3cf1010 and FDE 0x3d14c80..0x3d15aab have the same length', 'and the same 95 operand positions. At +0x19 the former uses the', 'displacement 0x1fa8, the latter 0x3ac8. The 0x1b20 difference', 'equals the size difference of the two layouts. The two direct call', 'operands at +0x478 and +0xd52 change from 0x3d13650 to 0x3d0c700.', 'The other 93 decoded referents agree. The 1035-byte helper at', '0x3d0c700 remains to be reconstructed in this chain.', '', '## Implementation and comparison', '', "[build.sh](build.sh) reuses the repository's MIT probe and changes", 'the exported instantiation from Outer<F13g, Gs> to Outer<F13, Gs>.', 'This combines the large payload with the second set of map types.', 'The declaration order, niche classes and opaque leaves come from', 'that probe. The build invokes no captured or compiled executable.', 'The unresolved sink is tolerated only for producing ThinLTO objects.', 'No linked binary or operational state implementation is claimed.', '', 'Two Rust 1.95.0 builds at opt-level 3, checked overflow, v0 names', 'and 16 CGUs give the same [3627-byte STT_FUNC](bodies.bin).', '3258 raw bytes agree and 3247/3247 fixed bytes agree. This is the', 'only fixed match among 11 equal-length FDEs. The 0x27a8-byte layout', 'gives 3013/3247. Only four-byte PLT32 and GOTPCREL RELAs with addend', '-4 are masked. The replay checks allocator and cleanup slots and', 'the resume PLT. It compares prior symbol names without ThinLTO', 'suffixes and checks type fragments at 14 unnamed local relocations.', 'One-bit operand mutations preserve masking and change the decoded', 'destination. A mutated opcode and a shortened frame fail. Unwind', 'comparison permits trailing zero CFA padding and symbolic personality', 'versus 0x5cad7b0.', '', '[offline.log](offline.log) records 45 distinct direct helper starts.', '35 operands reach 19 stand-ins. Of the remaining helpers, 16 match', 'outside object relocations, six differ there and four differ in', 'extent. These supporting checks give no extra credit. Helper bindings,', 'indirect dispatch, placement, transitive exception paths and final', 'ELF identity remain open. Next test 0x3d0c700 against the large', 'payload drop reached by the other boxed instances.', '', '## Inventory and replay', '', 'One additional physical dependency window, zero raw-equal, one', 'relocation-qualified. [inventory.py](inventory.py) finds one direct', 'edge from retained ABCI member 0x3d13b10. The frozen eight-component', 'proposal still has 10040 starts, 9795 aligned and 245 outside.', 'External unregistered targets fall from 982 to 981.', '', 'Bash from repository root, Linux x86-64, Python 3.12, Capstone', '5.0.7 and pyelftools 0.33. Keep out/edges.jsonl from the map review.', '', '```bash', 'set -euo pipefail', 'p=research/work-items/RE-001-node115-large-state-owner', 'for i in a b; do', '    bash "$p/build.sh" "$w/owner-$i"', '    python3 -B "$p/check.py" "$w/owner-$i" | diff -u "$p/offline.log" -', 'done', 'python3 -B "$p/inventory.py" "$w/out/edges.jsonl" | diff -u "$p/inventory.log" -', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B "$p/register.py"', 'python3 -B tools/byte_window_overlaps.py', 'make verify reproduce catalogue-check', '```', '', 'Initial export appends --write to check.py and --register to', 'register.py before make catalogue. The row goes to dep-rust-core-02.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['0482214a98eace2c3048ff4f4e4010caf20c8ce6998f3cb5554462592f21e64c  README.md', '11fd541fdcf45e69ff61951bf0c574c7cae7f822b1d9fc4fafdf32fab92ea379  census.py', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'acf14376ebd9684a41052458b8f9343450764f69dc455be75136f8899d3371d8  inventory.py', '6068e39978c297b7681df950374c5946410674d37af2c52c629f469e3eb6493b  register.py', '232e7d08dd9b212e1bff69d9022fea17a236cc4f03df57227a7baa137c2c8130  build.sh', '163184189bf1683b6ed5dabb70bb071ac4943845fbe65f315723dff50a5d15b3  inventory.log', 'b9653dd9884f262d878b20805d9026c729adc02a27a46a0657e3f05ff1af22f8  offline.log', '2184110e2461cd800bbb7d1538969e9ef7e7dbaa6df2922994bb44c5e25ac51b  census.json', '550c493bb66d06f3a36da90ff9d7981b48a3fc9e49aef989450e91ce99323a40  bodies.bin']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

assert __debug__ and sys.argv[2:] in ([],['--write'])
here = Path(__file__).resolve().parent
prior = here.parent/'RE-002-node115-perpdex-owner-drop'
t = Target()
assert sha(t.data)==a.SHA
print('node #115',a.SHA)
v,small = 0x3d14c80,0x3cf1010
previous = json.loads((prior/'records.json').read_bytes())
assert previous['target_sha256']==a.SHA
reference, = [r for r in previous['records'] if r['start']==small]
off = reference['source_offset']
short = (prior/'bodies.bin').read_bytes()[off:off+3627]
assert sha(short)==reference['source_body_sha256']
native = t.body(v)
assert len(native)==len(t.body(small))==len(short)==3627
print('range',hex(v),hex(t.fdes[v]['end']))
objects = {}
for f in sorted(Path(sys.argv[1]).glob('app.app.*.rcgu.o')):
    obj = uw.Object(f.read_bytes())
    for syms,sec,pos,n in obj.functions():
        for name in syms:
            objects.setdefault(name,[]).append((obj,sec,pos,obj.body(sec,pos,n)[0]))
symbol, = [s for s in objects if '5Outer' in s and '3F13Nt' in s and '2Gs' in s]
(e,sec,pos,code), = objects[symbol]
assert len(code)==3627
rel = {k-pos:r for k,r in sorted(e.relocations(sec).items()) if pos<=k<pos+len(code)}
current = refs(t,v,native)
old = refs(t,small,t.body(small))
assert list(rel)==list(current)==list(old)
assert t.relative[0x64df4a0]==0x635de30 and t.relative[0x64df4c0]==0x1680cab
assert a.imports(t)[0x63f0a50]=='_Unwind_Resume'
links,fields,changes = [],[],[]
support = {}
# The prior packet had blank symbol names at these local relocations.
local = {0xc00:'E512',0xcc3:'E288',0xd2e:'String',0xd3a:'M3938130',0xd46:'Kj2_',
         0xd6a:'M3932310',0xd76:'K16',0xd82:'Ayja_',0xd8e:'K18',0xd9a:'Ahj29_',
         0xdbe:'Ayj3_',0xdca:'Ayj4_',0xdd6:'E40',0xe19:'W29'}
for (k,(kind,s,add)),prior_link in zip(rel.items(),reference['resolution'],strict=True):
    ins,d = current[k]
    label = e.symbol(s)
    assert prior_link['offset']==k and prior_link['field_target']==old[k][1]
    if k in (0x478,0xd52):
        assert prior_link['symbol']=='n115_2ac2800' and label=='n115_2ab4180'
        assert (old[k][1],d)==(0x3d13650,0x3d0c700)
        changes.append(k)
    else:
        assert d==old[k][1]
        if k in local:
            assert not prior_link['symbol'] and 'drop_in_place' in label and local[k] in label
        else:
            assert label.split('.llvm.')[0]==prior_link['symbol']
    assert code[k:k+4]==bytes(4) and add==-4
    assert kind==(9 if d in (0x64df4a0,0x64df4c0) else 4)
    fields.append(dict(offset=k,width=4,kind=kind,addend=add))
    links.append(dict(site=hex(ins.address),instruction=ins.bytes.hex(),symbol=label,destination=hex(d)))
    if d in t.fdes and d not in support and d!=0x63f0a50:
        h = t.body(d)
        item = dict(destination=hex(d),symbol=label,target_size=len(h),target_sha256=sha(h))
        support[d]=item
        if label.startswith('n115_'):
            item['status']='stand-in'
        elif len(objects.get(label,[]))!=1:
            item['status']='unresolved symbol'
        else:
            obj,section,start,b = objects[label][0]
            item.update(source_size=len(b),source_sha256=sha(b))
            item['status']='extent'
            if len(b)==len(h):
                masks=[dict(offset=k0-start,width=4,kind=ty,addend=ad)
                       for k0,(ty,_,ad) in sorted(obj.relocations(section).items())
                       if start<=k0<start+len(b)]
                assert all(m['kind'] in (2,4,9) and m['addend']==-4 for m in masks)
                result=compare(b,h,masks)
                item.update(comparison=result,relocations=masks)
                item['status']='fixed' if result['relocation_qualified'] else 'different'
assert changes==[0x478,0xd52] and fields==reference['relocations']
assert [k for k,(_,d) in current.items() if d==0x3d13b50]==[0x12]
print('support',sorted(Counter(item['status'] for item in support.values()).items()))
print('stand-in operands',sum(i['symbol'].startswith('n115_') for i in links))
positive = compare(code,native,fields)
negative = compare(short,native,fields)
assert positive['relocation_qualified'] and not negative['relocation_qualified']
print('raw',positive['raw_equal_bytes'],'fixed',positive['non_relocation_bytes'],'fields',len(fields))
print('smaller owner fixed',negative['equal_non_relocation_bytes'])
assert not compare(bytes([code[0]^1])+code[1:],native,fields)['relocation_qualified']
for k in rel:
    bad=bytearray(native)
    bad[k]^=1
    assert compare(code,bad,fields)['relocation_qualified'] and refs(t,v,bad)[k][1]!=current[k][1]
peers = [x for x,r in t.fdes.items() if r['end']==x+len(code)]
matches = [x for x in peers if compare(code,t.body(x),fields)['relocation_qualified']]
assert matches==[v]
print('peers',len(peers),'fixed matches',list(map(hex,matches)))
frame,target = e.frame(sec,pos),uw.Image(t.data).frame(v)
assert set(uw.differences(frame,target)) <= {'cfa','personality'}
assert (frame['personality'],target['personality'])==('rust_eh_personality','0x5cad7b0')
end = uw.program_end(frame['cfa'])
assert end==uw.program_end(target['cfa']) and frame['cfa'][:end]==target['cfa'][:end]
assert not any(frame['cfa'][end:]) and not any(target['cfa'][end:])
assert 'range' in uw.differences(dict(frame,range=len(code)-1),target)
incoming=[]
for src,site in [(0x3d13b10,0x3d13b17),(0x3c13610,0x3c136ca)]:
    b=t.body(src)
    ins,d=refs(t,src,b)[site-src+1]
    assert ins.address==site and d==v and ins.mnemonic=='call'
    assert b.count(bytes.fromhex('bec8420000'))==(2 if src==0x3d13b10 else 1)
    if src==0x3c13610:
        assert b[0x5b:0x60].hex()=='bfc8420000' and b[0x6e:0x73].hex()=='bac8420000'
    incoming.append(dict(start=hex(src),end=hex(src+len(b)),call=hex(site),body=b.hex()))
assert t.relative[0x64e73a0]==0x3c13610
record=dict(start=v,end=v+len(code),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
            source_body_sha256=sha(code),symbol=symbol,comparison=positive,relocations=fields,
            bindings=links,frame=target,source_frame=frame,peers=len(peers),source_offset=0)
doc=dict(target_sha256=a.SHA,records=[record],control=negative,incoming=incoming,support=list(support.values()))
for file,data in [('bodies.bin',code),('census.json',json.dumps(doc,indent=2,default=bytes.hex).encode()+b'\n')]:
    if sys.argv[2:]:
        (here/file).write_bytes(data)
    assert (here/file).read_bytes()==data
