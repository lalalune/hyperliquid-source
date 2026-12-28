"""Three Locus drops and the landing pads that disambiguate them."""
from pathlib import Path
import json
import struct
import sys
sys.path.insert(0,'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target,refs,compare,sha,uw,a

assert __debug__ and sys.argv[2:] in ([],['--write'])
here = Path(__file__).resolve().parent
t = Target()
assert sha(t.data)==a.SHA
image = uw.Image(t.data)
print('Linux x86-64 #115',a.SHA)
F,P,R,O = 0x64df4a0,0x64df4c0,0x63f0a50,0x64df520
assert [t.relative[x] for x in (F,P,O)]==[0x635de30,0x1680cab,0x1681da0]
assert a.imports(t)[R]=='_Unwind_Resume'
L,H = 0x647a820,0x647a910
ROW = 0x3d93110
A,B,C,D,E,G,J = 0x392fc20,0x458fb60,0x39094e0,0x3937ca0,0x4590b50,0x3905690,0x3935f50
names = {F:'_rjem_sdallocx',O:'panic_const_add_overflow',P:'panic_in_cleanup',R:'_Unwind_Resume',
         A:'BTreeMap',B:'VecDeque',C:'dying_next',D:'BTreeMap',E:'VecDeque',G:'dying_next',
         J:'BTreeMap',ROW:'field..Block'}
rows = [
 (0x3031ba0,0x30306c0,0x3029470,0x3026f50,0x30017d0,0x30152f0,0x3006660,0x30336a0,0x30293d0),
 (0x3d13b50,0x3d12d90,0x3d0cbb0,0x3d0a590,0x3cedae0,0x3cfabf0,0x3cf0740,0x3d16220,0x3d0cb10),
 (0x3f44450,0x3f43120,0x3f3c160,0x3f39ab0,0x3f1b750,0x3f2d630,0x3f20e90,0x3f45f20,0x3f3c0c0)]
roots = [r[0] for r in rows]
import csv
table = here.parent/'RE-009-node115-locus-context-root-captures'/'captures.tsv'
with table.open() as stream:
    fields = list(csv.DictReader(stream,delimiter='\t'))[:16]
assert [r['path'] for r in fields]==[f'0.{i}' for i in range(16)]
drops = [0,0x3d105e0,0x3d12d90,0x3d0cbb0,0x3cedae0,0,0,0x3cfabf0,
         0x3d0a590,0x3d13400,0,0x3cf0740,0x3d16220,0,0,0x3d0cb10]
sizes = [128,24,1520,400,72,1,1,32,336,24,256,72,32,1,8,64]
for field,size,drop in zip(fields,sizes,drops,strict=True):
    d = int(field['descriptor'],16)
    words = [t.relative.get(d+8*i,x) for i,x in enumerate(struct.unpack('<5Q',t.read(d,40)))]
    assert words==[drop,size,1 if size==1 else 8,int(field['visit'],16),int(field['create'],16)]
    field.update(size=size,drop=hex(drop))
assert not set(roots).intersection(t.relative.values())


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Locus destruction at three distinct addresses', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Static analysis, ELF VAs with exclusive ends. Reference f07d96e782', 'plus the [vector comparison](../RE-001-node115-clearinghouse-vector/).', 'ABCI research allocation, rust-core dependency. No gate requested.', '', '## Evidence', '', 'The [ABCI member list](../RE-001-node115-map-drop-owners/members.tsv)', 'includes the open entry at 0x32caf70. It calls 0x3031ba0 at 0x32cbddd', 'and 0x32d08d9, both with the stack address at +0x7230. Another', 'copy at 0x3d13b50 receives the staged value at 0x3c2f328 in the', '[unwind path](../RE-009-i3923-abci-ownership-unwind-staging/).', 'The third at 0x3f44450 has a direct caller at 0x41145ad and a tail', 'jump from 0x3f28129. The incoming records in [census.json](census.json)', 'contain caller bounds and instruction prefixes. A .text scan for E8', 'and E9 requires a matching instruction decoded from a covering FDE.', 'The three starts have no relative pointer in the parsed table.', 'Indirect calls remain open.', '', 'All three visit the vector at +0x7c0 and use 0x3d93110 for the', '1296-byte element on both paths. They drop the spot state at +0x80', 'and fee tracker at +0x7d8. The two indexed tables at +0x968 and', '+0x9b0 release arrays of stride 96 and 232. The two owning maps', 'use strides 48 and 208. The set at +0xb78 precedes the second', 'indexed table in destruction order. The final map at +0xa38 has', '32-byte rows. [check.py](check.py) compares all 16 offsets from', 'the compiled projection against the [capture order](../RE-009-node115-locus-context-root-captures/captures.tsv)', 'and rechecks each descriptor including size, alignment, destructor', 'and both methods in the ELF. The middle copy uses the descriptor', 'targets for scl, ftr, ust, uaR, blp, uac, vlt and msc. See the', '[independent decoding order](../RE-008-locus-msc-fields-115/).', '', '## Implementation and comparison', '', '[field.rs](field.rs) models declaration order and ownership.', 'The two-case tags and nonzero word model Rust layout constraints.', 'They do not establish actual discriminants. The clearinghouse', 'element, spot state, fee tracker, pool and vault payloads use', 'size-preserving stand-ins with potentially unwinding destruction.', 'The first equal-length trial had its vector at +0xb80. Restoring', 'eight-byte alignment and adjusting which fields have unused', 'representations puts it at +0x7c0. Four CGUs give a 755-byte', 'negative control. Two 16-CGU builds with ThinLTO import limit 45,', 'checked overflow and the Wave 20 lock produce one [body](bodies.bin).', '', '| FDE | Callers | Sites | Raw | Fixed | Fields |', '|---|---:|---:|---:|---:|---:|', '| 0x3031ba0..0x30320b3 | 5 | 12 | 1140/1299 | 1131/1131 | 42 |', '| 0x3d13b50..0x3d14063 | 3 | 3 | 1137/1299 | 1131/1131 | 42 |', '| 0x3f44450..0x3f44963 | 5 | 10 | 1135/1299 | 1131/1131 | 42 |', '', 'Three of 16 equal-length FDEs qualify outside four-byte PLT32,', 'GOTPCREL and PC32 RELAs with addend -4. Ordered bindings distinguish', 'all three. The two hashbrown panic Locations at 0x647a820 and', '0x647a910 match the object by path suffix and coordinates 2489:9', 'and 169:43. Directory prefixes and full data identity are unresolved.', 'See [offline.log](offline.log) for 13 supporting matches and 19', 'direct helper extent mismatches. These include 86 versus 982 bytes', 'for the element, compared separately in the vector packet.', 'No additional credit for support functions. Frame comparison', 'allows symbolic personality versus 0x5cad7b0 and terminal CFA zeros.', 'A shortened range and a flipped opcode fail. Mutating each operand', 'individually preserves fixed equality and changes its destination.', 'Transitive helper, indirect, data, placement and final ELF checks remain open.', '', '## Inventory and replay', '', 'Three disjoint dependency intervals, 3897 bytes, zero raw-equal,', 'three relocation-qualified. [inventory.log](inventory.log) counts', 'the two ABCI edges once, reducing external unregistered starts from', '983 to 982 on the frozen graph. The first-party proposal remains', '10040 starts with 9795 aligned and 245 outside. Next resolve the', '3627-byte callers at 0x3007980, 0x3cf1010, 0x3d14c80 and 0x3f22170.', '', 'From the repository root on Linux x86-64, Bash, Rust 1.95.0, Python', '3.12, Capstone 5.0.7 and pyelftools 0.33. Retain the work directory', 'from the vector and OutcomeTracker replays, including the locked', 'indexmap 2.7.1 dependency cache.', '', '```bash', 'set -euo pipefail', 'p=research/work-items/RE-001-node115-locus-drops', 'for i in a b; do', '    bash "$p/build.sh" "$w/leaf-$i" "$w/locus-$i"', '    python3 -B "$p/check.py" "$w/locus-$i" | diff -u "$p/offline.log" -', 'done', 'python3 -B "$p/inventory.py" "$w/out/edges.jsonl" | diff -u "$p/inventory.log" -', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B "$p/register.py"', 'python3 -B tools/byte_window_overlaps.py', 'make verify reproduce catalogue-check', '```', '', 'Initial generation appends --write to check.py and --register to', 'register.py before make catalogue. All three go to dep-rust-core-02.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['5c31cfbc37cae5399fc5cef06d8b71eb060257993701c4f70aad7f5b2006dca3  README.md', 'a6de4979437b8aff9d2b8a05524d8aee11d0f01f999e1325a8f13754375d4f32  census.py', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '1306858a55207f3c79db93375557fdc45a1178777cf68bdc6289d8116f0af201  inventory.py', '6068e39978c297b7681df950374c5946410674d37af2c52c629f469e3eb6493b  register.py', 'd91580217bd1c20f0a22a207a338c92bae6e62a2a669570996824c8c14206442  field.rs', 'a1b75aa5a58a047a3eee31e2b50c86fea2be479f6f2cea4a270d2e59a9abf086  build.sh', '0c33b4303e997978ca30db5ded48d55eecab978d3c009c94d5d5c76d1b164c28  inventory.log', 'ba7152e2ef517756098828f9cb8184f93b0fe468c94ecc5cc266131d49061cf4  offline.log', 'f80b2ca1c9599d38615ae7f4b336b318b67d482d8235b696c2fffb3e8593c441  census.json', 'e250bfe9a25b736132b5fe2929e8e0e775e4d189027a9d61665ab343b8a7a51b  bodies.bin']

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

def load(units):
    result = {}
    for f in (Path(sys.argv[1])/str(units)).glob('field.field.*.rcgu.o'):
        e = uw.Object(f.read_bytes())
        for syms,sec,pos,n in e.functions():
            for name in syms:
                assert name not in result
                result[name]=e,sec,pos,e.body(sec,pos,n)[0]
    return result


def location(e,s,d):
    if not e.syms[s][2]:
        label = e.symbol(s)
        e,s = next((obj,j) for obj in units for j,row in enumerate(obj.syms)
                   if row[2] and obj.symbol(j)==label)
    _,_,sec,pos,_ = e.syms[s]
    kind,label,add = e.relocations(sec)[pos]
    _,_,buf,off,_ = e.syms[label]
    n,line,col = struct.unpack('<QII',e.section(sec)[pos+8:pos+24])
    m,x,y = struct.unpack('<QII',t.read(d+8,16))
    suffix = b'/hashbrown-0.15.2/src/raw/mod.rs'
    actual = t.read(t.relative[d],m)
    compiled = e.section(buf)[off+add:off+add+n]
    assert kind==1 and actual.endswith(suffix) and compiled.endswith(suffix)
    assert (line,col)==(x,y)==((2489,9) if d==L else (169,43))
    return dict(path_suffix=suffix.decode(),line=line,column=col,target_length=m)


objects = load(16)
units = {row[0] for row in objects.values()}
root, = [s for s in objects if 'field..State' in s]
bad = load(4)[root][-1]
assert len(bad)==755
doc = dict(target_sha256=a.SHA,control=[len(bad),sha(bad)],records=[],prior=[],gaps=[],fields=fields)
symbols = {v:root for v in roots}


def check(v,expected):
    name = symbols[v]
    e,sec,pos,code = objects[name]
    native = t.body(v)
    assert len(code)==len(native)
    rel = {k-pos:r for k,r in sorted(e.relocations(sec).items()) if pos<=k<pos+len(code)}
    observed = refs(t,v,native)
    assert list(rel)==list(observed)
    masks,links = [],[]
    for (k,(kind,s,add)),dst in zip(rel.items(),expected,strict=True):
        ins,d = observed[k]
        sym = e.symbol(s)
        assert dst==d and add==-4 and code[k:k+4]==bytes(4)
        record = dict(site=hex(ins.address),instruction=ins.bytes.hex(),destination=hex(d))
        if d in (L,H):
            assert kind==2 and ins.mnemonic=='lea'
            record.update(location(e,s,d))
        else:
            assert kind==(9 if d in (F,P,O) else 4)
            assert names[d] in sym and symbols.setdefault(d,sym)==sym
            record['symbol']=sym
        masks.append(dict(offset=k,width=4,kind=kind,addend=add))
        links.append(record)
    result = compare(code,native,masks)
    assert result['relocation_qualified']
    assert not compare(bytes([code[0]^1])+code[1:],native,masks)['relocation_qualified']
    for k in rel:
        changed = bytearray(native)
        changed[k]^=1
        assert compare(code,changed,masks)['relocation_qualified']
        assert refs(t,v,changed)[k][1]!=observed[k][1]
    frame,target = e.frame(sec,pos),image.frame(v)
    assert set(uw.differences(frame,target)) <= {'cfa','personality'}
    assert (frame['personality'],target['personality']) in [(None,None),('rust_eh_personality','0x5cad7b0')]
    end = uw.program_end(frame['cfa'])
    assert end==uw.program_end(target['cfa']) and frame['cfa'][:end]==target['cfa'][:end]
    assert not any(frame['cfa'][end:]) and not any(target['cfa'][end:])
    assert 'range' in uw.differences(dict(frame,range=len(code)-1),target)
    r = dict(start=v,end=v+len(code),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
             source_body_sha256=sha(code),symbol=name,comparison=result,relocations=masks,
             bindings=links,frame=target,source_frame=frame)
    if v in roots:
        peers = [x for x,row in t.fdes.items() if row['end']==x+len(code)]
        matches = sorted(x for x in peers if compare(code,t.body(x),masks)['relocation_qualified'])
        assert matches==roots
        assert [x for x in matches if [d for _,d in refs(t,x,t.body(x)).values()]==expected]==[v]
        print('peers',len(peers),'fixed',list(map(hex,matches)),'bound',hex(v))
        r.update(source_offset=0,peers=len(peers),fixed_matches=matches)
        doc['records'].append(r)
    else:
        r.update(source_hex=code.hex())
        doc['prior'].append(r)
    print(hex(v),len(code),'raw',result['raw_equal_bytes'],'fixed',result['non_relocation_bytes'],'fields',len(rel))
    return r


offsets = objects['offsets'][-1]
doc['offset_code'] = offsets.hex()
stores = [(i.operands[0].mem.disp,i.operands[1].imm) for i in t.disassemble(0,offsets)
          if i.mnemonic=='mov' and 'ptr [rdi' in i.op_str]
assert stores==[(8*j,int(f['compact_offset'],16)) for j,f in enumerate(fields)]
print('compiled offsets', [hex(v) for _,v in stores])
unresolved = [ROW,C,E,G]
for v,scl,ftr,blp,ust,uar,uac,vlt,msc in rows:
    names.update({scl:'field..Wide',ftr:'field..Block',blp:'field..Wide',ust:'IndexMap',
                  uar:'field..M',uac:'IndexMap',vlt:'field..M',msc:'field..Misc'})
    order = [ROW,F,scl,ftr,F,F,A,B,F,blp,C,F,F,D,E,F,F,G]+[L,H,O]*2
    order += [F,F,F,F,ROW,F,scl,ftr,ust,uar,blp,J,P,uac,vlt,msc,R,P]
    check(v,order)
    check(ust,[F,F,L,H,O,F,R])
    check(uac,[F,F,L,H,O,F,R])
    check(msc,[F,G])
    unresolved.extend([scl,ftr,blp,uar,vlt])
check(J,[C])
# Tree and deque branches of the address maps.
names.update({0x3904b80:'dying_next',0x392d9f0:'BTreeMap',0x38f5180:'IntoIter',
              0x4533610:'VecDeque',0x3910610:'dying_next',0x38f6670:'Block',0x38f2200:'IntoIter'})
check(A,[0x3904b80,0x392d9f0,0x3904b80,0x38f5180,R,P])
check(B,[0x392d9f0]*3+[P,0x392d9f0,0x4533610,R,P,P])
check(D,[0x3910610,0x38f6670,0x3910610,0x38f2200,R,P])
for dst in unresolved:
    model = objects[symbols[dst]][-1]
    print('unresolved',hex(dst),len(model),len(t.body(dst)))
    doc['gaps'].append(dict(start=dst,source_size=len(model),target_size=len(t.body(dst)),
                            source_sha256=sha(model),target_sha256=sha(t.body(dst))))
    if len(model)==len(t.body(dst)):
        e,sec,pos,_ = objects[symbols[dst]]
        mask = [dict(offset=k-pos,width=4,kind=kind,addend=add)
                for k,(kind,sym,add) in sorted(e.relocations(sec).items()) if pos<=k<pos+len(model)]
        outcome = compare(model,t.body(dst),mask)
        doc['gaps'][-1].update(comparison=outcome,relocations=mask,source_hex=model.hex())
        print(hex(dst),outcome['equal_non_relocation_bytes'],outcome['non_relocation_bytes'])
# A rel32 byte scan only proposes sites. Confirm each by decoding from the FDE.
import bisect
import io
import re
from elftools.elf.elffile import ELFFile
text = ELFFile(io.BytesIO(t.data)).get_section_by_name('.text')
base = text['sh_addr']
buf = text.data()
starts = sorted(t.fdes)
incoming = {v:[] for v in roots}
for candidate in re.finditer(b'[\xe8\xe9]',buf):
    offset = candidate.start()
    if offset+5>len(buf):
        continue
    site = base+offset
    dst = site+5+struct.unpack_from('<i',buf,offset+1)[0]
    if dst not in incoming:
        continue
    i = bisect.bisect_right(starts,site)-1
    if i<0 or t.fdes[starts[i]]['end']<site+5:
        continue
    src = starts[i]
    pair = refs(t,src,t.body(src)).get(site+1-src)
    if pair is None or pair[0].address!=site or pair[0].mnemonic not in ('call','jmp'):
        continue
    assert pair[1]==dst
    prefix = t.body(src)[max(0,site-src-12):site-src+5]
    incoming[dst].append([hex(src),hex(t.fdes[src]['end']),hex(site),prefix.hex()])
for dst, counts in zip(roots,[(5,12),(3,3),(5,10)],strict=True):
    hits = incoming[dst]
    assert (len({r[0] for r in hits}),len(hits))==counts
    print(hex(dst),'callers and sites',*counts)
doc['incoming'] = {hex(k):v for k,v in incoming.items()}
for file,data in [('bodies.bin',objects[root][-1]),('census.json',json.dumps(doc,indent=2,default=bytes.hex).encode()+b'\n')]:
    if sys.argv[2:]:
        (here/file).write_bytes(data)
    assert (here/file).read_bytes()==data
