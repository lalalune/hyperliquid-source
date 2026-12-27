"""RE-001 #3929. Match two PerpMeta drop shapes and anchor nine physical copies."""
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0, 'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target, sha, compare, refs, uw, a, ROOTS

HERE = Path(__file__).resolve().parent
assert __debug__ and sys.argv[2:] in ([], ['--write'])
t = Target()
assert sha(t.data) == a.SHA
image = uw.Image(t.data)
FREE, RESUME = 0x64df4a0, 0x63f0a50
assert t.relative[FREE] == 0x635de30 and a.imports(t)[RESUME] == '_Unwind_Resume'
GROUPS = [
    ((0x458ea60, 0x393dd50), [(0x302d8a0, 0x3026520), (0x3f40580, 0x3f39080), (0x44e2fc0, 0x44e13c0)]),
    ((0x2471e20, 0x24fb0a0), [(0x18a5220, 0x189e700), (0x1db2fe0, 0x1dabd60), (0x2c9f7f0, 0x2c972e0)]),
    ((0x524d510, 0x585c480), [(0x4879320, 0x4872860), (0x563ad10, 0x5631990), (0x5b23800, 0x5b1c7a0)]),
]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Three copies of the 96-byte metadata receiver drop', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'ELF VAs, exclusive ends. Static analysis only. Reference 7d6b824a752ef90a868438a85a7b3ec62036a9b6 plus the bound-fields, leaf-receivers and record-drops packets.', 'Scope is shared rust-core and rust-alloc glue reached through the ABCI root. No component gate change.', '', '## Evidence', '', 'The [field visitor](../RE-001-node115-bound-fields/README.md) at 0x4504270', 'loads descriptor 0x648dee8 at 0x4504286. Its first three pointer slots bind', '0x44e13c0, 0x3d1c950 and 0x3d1c8f0. Of the nine physical starts below,', 'only 0x44e13c0 is the destination of an ELF relative relocation.', 'The +24 visitor gives field offsets 0, 80, 48, 88, 24. Their descriptor', 'sizes are 24, 8, 32, 8, 24. Non-null drops are 0x3d139c0, 0x3cf6740,', '0x3d09a70. The middle drop at 0x3cf6740 and the complete receiver at', '0x44e13c0 both bind the same two collection helpers.', '', '| Parent | First drop | Second at +96 | Third at +328 |', '|---|---|---|---|', '| 0x302d8a0 | 0x3026520 | 0x302cd20 | 0x302c6a0 |', '| 0x3f40580 | 0x3f39080 | 0x3f3f930 | 0x3f3f360 |', '| 0x44e2fc0 | 0x44e13c0 | 0x44e28e0 | 0x44e2170 |', '', 'These 679-byte caller FDEs call the three methods at +14, +23 and +35.', 'Six 881-byte callers have the same prefix structure. Their first drops', 'have length 286. The [clearinghouse sequence](../RE-007-risk-clearinghouse-sequence/README.md)', 'left a 556-byte substitute against 0x189e700 and 0x3026520.', 'The two shapes here match both. The PerpMeta name is inferred from', 'those exit paths and the repeated field order. Neither matching bytes', 'nor a common descriptor implies a unique source type.', '', '## Implementation and comparison', '', '[slot.rs](slot.rs) models a vector of 32-byte rows with one buffer, two', 'opaque words, a deque or B-tree map and a final buffer in visit order.', 'Rust places the two words at +80 and +88. The outer map row stride is', '72 bytes and the inner row stride 40. String, word and key types stand', "in for layout and destruction. Taking the two consuming iterators' drop", 'addresses changes which helpers are outlined. With 16 CGUs, exposing', 'them produces the 376-byte body. Omitting them gives the 286-byte form.', 'Four CGUs with both addresses gives 491 bytes and fails the extent test.', '', '[check.py](check.py) checks the ELF digest, descriptor, receiver offsets,', 'caller prefixes, full STT_FUNCs against all 195 and 110 equal-size FDEs,', 'and each ordered set of references. Of 195, three match outside ten', 'four-byte RELA operands each. Each has 337/376 bytes raw equal and', '336/336 fixed equal. All three call 0x458ea60 and 0x393dd50 and share', 'the same compiled body. Count each disjoint physical interval once,', 'one fixed-byte family and one destination set. Of 110, six match,', 'one family with two distinct destination sets. They are already covered', 'by harness-rematch-05 and receive no further registration.', '', 'For the receivers only GOTPCREL allocator fields and PLT32 drop and resume fields with -4', 'addends are masked. The allocator slot resolves to 0x635de30.', 'One-bit changes of a fixed byte and each destination field are checked.', 'The latter still pass masked comparison and must change the binding.', 'Each frame checks its range, LSDA, CIE and CFA instructions, allowing', 'zero padding and symbolic personality versus 0x5cad7b0. Shortening', 'the frame is rejected. [census.json](census.json) records frames, raw', 'differences, calls, symbols, parents and the 286-byte object. [bodies.bin](bodies.bin)', 'holds the shared 376-byte body followed by the two new helpers. [offline.log](offline.log) records peer', 'counts and results for both builds.', '', "The shorter shape's two BTreeMap and two VecDeque helper targets also", 'match outside the recorded fields, 252 and 406 fixed bytes per copy.', 'Their downstream bindings and unwind are outside this auxiliary check.', "The larger shape's original probe emits 262 and 989 bytes against", '841 and 1005. The latter at 0x393dd50 already has a distinct rust-core', 'comparison. Its binding to the current model remains open.', '', '## Deque cleanup', '', '[row.rs](row.rs) isolates the 72-byte row. The 8-byte leading key', 'space, buffer at +8, nested collection at +32 and final word preserve', 'the destruction offsets. The key space can include padding. The row', 'and inner iterator addresses are exposed alongside deque and slice', 'drops. Four CGUs and LLVM inline threshold 250 produce the following', 'complete functions. These are probe settings. Two CGUs give a', '918-byte combined drop and no 841-byte body.', '', '| ELF VA | Role | Raw | Fixed | Equal-size FDEs | Matches |', '|---|---|---:|---:|---:|---:|', '| 0x458ea60 | VecDeque::drop | 789/841 | 789/789 | 31 | 1 |', '| 0x4532b50 | Dropper cleanup | 332/356 | 332/332 | 65 | 1 |', '| 0x452d280 | row drop | 191/203 | 191/191 | 205 | 4 |', '| 0x39077c0 | dying_next | 906/938 | 906/906 | 243 | 3 |', '', 'The deque relocation at +0x331 names Dropper and reaches 0x4532b50.', 'The slice drop has identical object bytes. Count one target. The row', 'and iterator symbols reached through both cleanup paths agree. All', 'four row copies use 0x39077c0. The three iterator copies use different', "Location addresses. The selected iterator's two PC32 references match", 'the object path and line/column at navigate.rs lines 600 and 198.', 'GOT slots 0x64df4c0 and 0x64df830 resolve to 0x1680cab and 0x1680c10.', 'These checks use the same field, mutation and frame rules as the', 'receivers. The four row and three iterator matches keep their earlier', 'registrations. Only the deque and guard are added beside the three', 'receivers. There is no first-party credit. The', '[map drop review](../RE-001-node115-map-drop-owners/README.md) traces', 'Foundation calls into this chain. The 0x44e2170 cleanup, outer iterator', 'model, data placement and final link remain open.', '', 'Main registered 0x4532b50 first (RE-001-i3929-slice-byte-map40), so this packet', 'keeps its comparison of that body but registers only the other four extents.', '', '## Reproduce', '', 'Linux x86-64, Bash, Python 3.12, Capstone 5.0.7, pyelftools 0.33,', 'Rust 1.95.0, locked offline archive-value-ownership dependencies.', 'Run from the repository root, assertions enabled.', '', '```bash', 'set -euo pipefail', 'p=research/work-items/RE-001-node115-perp-meta-copies', 'w=$(mktemp -d work/meta.XXXXXX)', 'for i in a b; do', '    bash research/work-items/RE-001-node115-leaf-receivers/build.sh "$w/lib-$i" "$w/drop-$i"', '    bash "$p/build.sh" "$w/lib-$i" "$w/out-$i"', '    python3 -B "$p/check.py" "$w/out-$i" | diff -u "$p/offline.log" -', 'done', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B "$p/register.py"', 'python3 -B tools/byte_window_overlaps.py', 'make verify catalogue-check', '```', '', 'Initial generation adds --write to check.py and --register to register.py', 'before make catalogue. The existing register_census_delta routine checks', 'overlaps before three new rows move to dep-rust-core-02 and one to dep-rust-alloc-02.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

from pathlib import Path as _ExactPath
if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')

def evidence(v):
    return dict(start=v, end=t.fdes[v]['end'], fde=hex(t.fdes[v]['fde']), target_body_sha256=sha(t.body(v)))


def model(profile):
    found = []
    symbols = {}
    for f in sorted((Path(sys.argv[1])/profile).glob('slot.slot.*.rcgu.o')):
        e = uw.Object(f.read_bytes())
        for names, sec, pos, n in e.functions():
            for name in names:
                code = e.body(sec, pos, n)[0]
                symbols[name] = (code,e,sec,pos)
                if 'drop_in_place$LT$slot..State$GT$' in name:
                    fields = [(k-pos, kind, e.symbol(sym), add) for k,(kind,sym,add) in
                              sorted(e.relocations(sec).items()) if pos <= k < pos+n]
                    found.append((name, code, fields, e.frame(sec, pos)))
    item, = found
    return item, symbols


def table(v):
    return [t.relative.get(v+8*k, x) for k,x in enumerate(struct.unpack('<5Q', t.read(v,40)))]


def edges(v):
    return {k:dst for k,(_,dst) in refs(t,v,t.body(v)).items()}


def caller(v, dest, n):
    body = t.body(v)
    assert len(body) == n
    assert body[19:23] == bytes.fromhex('488d7b60') and body[28:35] == bytes.fromhex('488dbb48010000')
    calls = [(ins.address, d) for ins,d in refs(t,v,body).values() if ins.mnemonic == 'call'][:3]
    assert [site-v for site,d in calls] == [14,23,35] and calls[0][1] == dest
    assert all(d in t.fdes for site,d in calls)
    return dict(**evidence(v), prefix=body[:40].hex(), calls=calls)


print('node #115', a.SHA)
assert ROOTS['0x4504270']['fields'][0] == [0,'0x648dee8',96,8,'0x44e13c0','0x3d1c950','0x3d1c8f0']
assert edges(0x4504270)[0x19] == 0x648dee8
assert table(0x648dee8) == [0x44e13c0,96,8,0x3d1c950,0x3d1c8f0]
visit = 0x3d1c950
tables = [0x6478288,0x6473fd0,0x64782b0,0x6474020,0x6477de0]
assert list(edges(visit).values())[:5] == tables
offsets = [0]
for i in t.disassemble(visit,t.body(visit)):
    if i.address >= visit+0x6f:
        break
    if i.mnemonic == 'lea' and i.op_str.startswith('rcx, [rdi'):
        offsets.append(i.operands[1].mem.disp)
    if i.mnemonic == 'add' and i.op_str.startswith('rdi, '):
        offsets.append(i.operands[1].imm)
assert offsets == [0,80,48,88,24]
assert [table(d)[1] for d in tables] == [24,8,32,8,24]
assert [table(d)[0] for d in tables] == [0x3d139c0,0,0x3cf6740,0,0x3d09a70]
assert [v for v in edges(0x3cf6740).values() if v not in (FREE,RESUME)] == list(GROUPS[0][0])
doc = dict(target_sha256=a.SHA, visitor=evidence(visit), fields=[[o,d,table(d)] for o,d in zip(offsets,tables)],
           records=[], prior=[], helpers={}, controls={})
bad = model('4')[0][1]
assert len(bad) == 491
doc['controls']['four_cgu'] = [len(bad),sha(bad)]
bodies = b''
for profile, size, groups in [('16',376,GROUPS[:1]),('joined',286,GROUPS[1:])]:
    (name, code, fields, frame), syms = model(profile)
    assert len(code) == size and len(fields) == 10
    offsets_code = syms['offsets'][0]
    assert [struct.unpack_from('<I', offsets_code,k)[0] for k in (6,14,22,30,38)] == offsets
    rows = [dict(offset=k,width=4,kind=kind,addend=add) for k,kind,_,add in fields]
    peers = [v for v,x in t.fdes.items() if x['end']-v == size]
    matches = sorted(v for v in peers if compare(code,t.body(v),rows)['relocation_qualified'])
    assert matches == sorted(v for _,pairs in groups for _,v in pairs)
    print(profile, size, 'length peers', len(peers), 'fixed matches', list(map(hex,matches)))
    for (first, second), pairs in groups:
        if size == 376:
            destinations = [FREE,FREE,first,FREE,second,FREE,RESUME,FREE,FREE,RESUME]
            roles = {first:'VecDeque',second:'IntoIter'}
        else:
            destinations = [FREE,FREE,first,second,FREE,FREE,RESUME,FREE,FREE,RESUME]
            roles = {first:'BTreeMap',second:'VecDeque'}
        roles.update({FREE:'_rjem_sdallocx',RESUME:'_Unwind_Resume'})
        for parent,v in pairs:
            native = t.body(v)
            result = compare(code,native,rows)
            assert result['relocation_qualified'] and not result['raw_equal']
            assert not compare(bytes([code[0]^1])+code[1:],native,rows)['relocation_qualified']
            links = []
            assert list(edges(v).values()) == destinations
            for (k,kind,symbol,add),dst in zip(fields,destinations,strict=True):
                ins,actual = refs(t,v,native)[k]
                assert actual == dst and add == -4 and code[k:k+4] == bytes(4)
                assert roles[dst] in symbol and kind == (9 if dst == FREE else 4)
                if dst in (first,second):
                    helper,elf,sec,pos = syms[symbol]
                    doc['helpers'][hex(dst)] = dict(**evidence(dst),symbol=symbol,source_length=len(helper),
                                                    source_sha256=sha(helper),edges=edges(dst))
                    if len(helper)==len(t.body(dst)):
                        sub = [dict(offset=h-pos,width=4,kind=kind_,addend=add_) for h,(kind_,sym_,add_) in
                               sorted(elf.relocations(sec).items()) if pos<=h<pos+len(helper)]
                        hr = compare(helper,t.body(dst),sub)
                        assert hr['relocation_qualified']
                        assert [row['offset'] for row in sub] == list(edges(dst))
                        doc['helpers'][hex(dst)].update(comparison=hr,source_hex=helper.hex(),relocations=sub)
                mutant = bytearray(native)
                mutant[k] ^= 1
                assert compare(code,mutant,rows)['relocation_qualified'] and refs(t,v,mutant)[k][1] != dst
                links.append([hex(ins.address),ins.bytes.hex(),symbol,hex(dst)])
            uw_target = image.frame(v)
            assert set(uw.differences(frame,uw_target)) <= {'cfa','personality'}
            assert frame['personality']=='rust_eh_personality' and uw_target['personality']=='0x5cad7b0'
            end = uw.program_end(frame['cfa'])
            assert end == uw.program_end(uw_target['cfa'])
            assert frame['cfa'][:end] == uw_target['cfa'][:end]
            assert not any(frame['cfa'][end:]) and not any(uw_target['cfa'][end:])
            assert frame['lsda']==uw_target['lsda'] and 'range' in uw.differences(dict(frame,range=size-1),uw_target)
            slots = [s for s,x in t.relative.items() if x == v]
            assert slots == ([0x648dee8] if v == 0x44e13c0 else [])
            entry = dict(**evidence(v),parent=caller(parent,v,679 if size==376 else 881),slots=slots,
                         symbol=name,source_body_sha256=sha(code),relocations=rows,bindings=links,
                         comparison=result,frame=uw_target,source_frame=frame)
            if size == 376:
                doc['records'].append(dict(**entry,source_offset=0))
                bodies = code
            else:
                doc['prior'].append(dict(**entry,source_hex=code.hex()))
            print(hex(parent),hex(v),result['raw_equal_bytes'],result['non_relocation_bytes'],len(fields))
for k,r in doc['helpers'].items():
    print(k,'target',r['end']-r['start'],'model',r['source_length'],r.get('comparison',{}).get('equal_non_relocation_bytes'))

# Resolve the exact chain of object symbols starting at VecDeque<T>::drop.
def objects(units):
    result = {}
    for f in sorted((Path(sys.argv[1])/f'rows-{units}').glob('row.row.*.rcgu.o')):
        e = uw.Object(f.read_bytes())
        for names, sec, pos, n in e.functions():
            for name in names:
                assert name not in result
                result[name] = (e, sec, pos, n)
    return result


def location(e, sym, dst):
    # PC32 to Location, whose first word has an absolute relocation to the path.
    _, _, sec, pos, _ = e.syms[sym]
    kind, label, add = e.relocations(sec)[pos]
    _, _, buf, off, _ = e.syms[label]
    info = e.section(sec)[pos+8:pos+24]
    assert kind == 1 and info == t.read(dst+8,16)
    n, line, column = struct.unpack('<QII', info)
    path = e.section(buf)[off+add:off+add+n]
    assert len(path) == n and path == t.read(t.relative[dst],n)
    return [path.decode(), line, column]


DEQUE, GUARD, ROW, ITER = 0x458ea60, 0x4532b50, 0x452d280, 0x39077c0
PANIC, UNWRAP = 0x64df4c0, 0x64df830
assert t.relative[PANIC] == 0x1680cab and t.relative[UNWRAP] == 0x1680c10
slots = {FREE:'_rjem_sdallocx', PANIC:'panic_in_cleanup', UNWRAP:'unwrap_failed'}
expected = {
    DEQUE: [FREE,FREE,ITER,FREE,FREE,ITER,ROW,PANIC,ROW,GUARD,RESUME,PANIC,PANIC],
    GUARD: [FREE,FREE,ITER,ROW,RESUME,PANIC],
    ROW: [FREE,FREE,ITER],
    ITER: [FREE]*4 + [0x646ebc0,UNWRAP,0x646ec38,UNWRAP],
}
peers = {DEQUE:[DEQUE], GUARD:[GUARD], ROW:[0x3008910,0x3d54a20,0x3d846c0,ROW],
         ITER:[0x2444fa0,ITER,0x51e06d0]}
objects4 = objects(4)
negative = objects(2)
assert not any(n == 841 for e,sec,pos,n in negative.values())
assert any(n == 918 and 'VecDeque' in name for name,(_,_,_,n) in negative.items())
doc['controls']['two_cgu'] = {'drop_in_place_vecdeque':918, 'deque_drop_841':False}
print('2 CGUs: 918-byte drop_in_place, no 841-byte body')
root, = [name for name,(_,_,_,n) in objects4.items() if 'VecDeque' in name and n==841]
symbols = {DEQUE:root}
doc['chain'] = []
for v in (DEQUE,GUARD,ROW,ITER):
    name = symbols[v]
    e,sec,pos,n = objects4[name]
    native = t.body(v)
    assert len(native) == n
    code = e.body(sec,pos,n)[0]
    fields = [(k-pos,kind,sym,add) for k,(kind,sym,add) in sorted(e.relocations(sec).items()) if pos<=k<pos+n]
    rows = [dict(offset=k,width=4,kind=kind,addend=add) for k,kind,sym,add in fields]
    lengths = [x for x,r in t.fdes.items() if r['end']==x+n]
    matches = sorted(x for x in lengths if compare(code,t.body(x),rows)['relocation_qualified'])
    assert matches == peers[v]
    result = compare(code,native,rows)
    assert not result['raw_equal'] and result['relocation_qualified']
    assert not compare(bytes([code[0]^1])+code[1:],native,rows)['relocation_qualified']
    operands = refs(t,v,native)
    assert list(operands) == [k for k,*_ in fields]
    links = []
    for (k,kind,sym,add),dst in zip(fields,expected[v],strict=True):
        ins,actual = operands[k]
        symbol = e.symbol(sym)
        assert actual == dst and add == -4 and code[k:k+4] == bytes(4)
        link = dict(site=hex(ins.address), instruction=ins.bytes.hex(), symbol=symbol, destination=hex(dst))
        if dst in expected:
            assert kind == 4 and symbols.setdefault(dst,symbol) == symbol
        elif dst in slots:
            assert kind == 9 and slots[dst] in symbol
            link['through_slot'] = hex(t.relative[dst])
        elif dst == RESUME:
            assert kind == 4 and symbol == '_Unwind_Resume'
        else:
            assert kind == 2
            link['location'] = location(e,sym,dst)
        mutant = bytearray(native)
        mutant[k] ^= 1
        assert compare(code,mutant,rows)['relocation_qualified'] and refs(t,v,mutant)[k][1] != dst
        links.append(link)
    frame, target = e.frame(sec,pos), image.frame(v)
    diffs = uw.differences(frame,target)
    assert set(diffs) <= {'personality','cfa'}
    if 'personality' in diffs:
        assert frame['personality']=='rust_eh_personality' and target['personality']=='0x5cad7b0'
    end = uw.program_end(frame['cfa'])
    assert end == uw.program_end(target['cfa'])
    assert frame['cfa'][:end] == target['cfa'][:end]
    assert not any(frame['cfa'][end:]) and not any(target['cfa'][end:])
    assert 'range' in uw.differences(dict(frame,range=n-1),target)
    copies = [dict(**evidence(x),edges=edges(x)) for x in matches]
    entry = dict(**evidence(v),symbol=name,source_body_sha256=sha(code),relocations=rows,
                 comparison=result,bindings=links,frame=target,source_frame=frame,copies=copies)
    if v == GUARD:
        assert 'Dropper' in name
        alias, = [s for s in objects4 if 'u5b$row..Row$u5d' in s]
        other,section,offset,size = objects4[alias]
        assert other.body(section,offset,size)[0] == code
        entry['slice_alias'] = alias
    if v in (DEQUE,GUARD):
        doc['records'].append(dict(**entry,source_offset=len(bodies)))
        bodies += code
    else:
        doc['chain'].append(dict(**entry,source_hex=code.hex()))
    print(hex(v),n,'raw',result['raw_equal_bytes'],'fixed',result['non_relocation_bytes'],
          'fields',len(fields),'matches',list(map(hex,matches)),'of',len(lengths))

for fn, data in [('bodies.bin',bodies), ('census.json',json.dumps(doc,indent=2,default=bytes.hex).encode()+b'\n')]:
    if sys.argv[2:]:
        (HERE/fn).write_bytes(data)
    assert (HERE/fn).read_bytes()==data
