"""RE-001 #3929. Match two PerpMeta drop shapes and anchor nine physical copies."""
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0, 'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target, sha, compare, refs, uw, a, ROOTS

HERE = Path(__file__).resolve().parent
if not (__debug__ and sys.argv[2:] in ([], ['--write'])):
    raise AssertionError()
t = Target()
if not (sha(t.data) == a.SHA):
    raise AssertionError()
image = uw.Image(t.data)
FREE, RESUME = 0x64df4a0, 0x63f0a50
if not (t.relative[FREE] == 0x635de30 and a.imports(t)[RESUME] == '_Unwind_Resume'):
    raise AssertionError()
GROUPS = [
    ((0x458ea60, 0x393dd50), [(0x302d8a0, 0x3026520), (0x3f40580, 0x3f39080), (0x44e2fc0, 0x44e13c0)]),
    ((0x2471e20, 0x24fb0a0), [(0x18a5220, 0x189e700), (0x1db2fe0, 0x1dabd60), (0x2c9f7f0, 0x2c972e0)]),
    ((0x524d510, 0x585c480), [(0x4879320, 0x4872860), (0x563ad10, 0x5631990), (0x5b23800, 0x5b1c7a0)]),
]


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
    if not (len(body) == n):
        raise AssertionError()
    if not (body[19:23] == bytes.fromhex('488d7b60') and body[28:35] == bytes.fromhex('488dbb48010000')):
        raise AssertionError()
    calls = [(ins.address, d) for ins,d in refs(t,v,body).values() if ins.mnemonic == 'call'][:3]
    if not ([site-v for site,d in calls] == [14,23,35] and calls[0][1] == dest):
        raise AssertionError()
    if not (all(d in t.fdes for site,d in calls)):
        raise AssertionError()
    return dict(**evidence(v), prefix=body[:40].hex(), calls=calls)


print('node #115', a.SHA)
if not (ROOTS['0x4504270']['fields'][0] == [0,'0x648dee8',96,8,'0x44e13c0','0x3d1c950','0x3d1c8f0']):
    raise AssertionError()
if not (edges(0x4504270)[0x19] == 0x648dee8):
    raise AssertionError()
if not (table(0x648dee8) == [0x44e13c0,96,8,0x3d1c950,0x3d1c8f0]):
    raise AssertionError()
visit = 0x3d1c950
tables = [0x6478288,0x6473fd0,0x64782b0,0x6474020,0x6477de0]
if not (list(edges(visit).values())[:5] == tables):
    raise AssertionError()
offsets = [0]
for i in t.disassemble(visit,t.body(visit)):
    if i.address >= visit+0x6f:
        break
    if i.mnemonic == 'lea' and i.op_str.startswith('rcx, [rdi'):
        offsets.append(i.operands[1].mem.disp)
    if i.mnemonic == 'add' and i.op_str.startswith('rdi, '):
        offsets.append(i.operands[1].imm)
if not (offsets == [0,80,48,88,24]):
    raise AssertionError()
if not ([table(d)[1] for d in tables] == [24,8,32,8,24]):
    raise AssertionError()
if not ([table(d)[0] for d in tables] == [0x3d139c0,0,0x3cf6740,0,0x3d09a70]):
    raise AssertionError()
if not ([v for v in edges(0x3cf6740).values() if v not in (FREE,RESUME)] == list(GROUPS[0][0])):
    raise AssertionError()
doc = dict(target_sha256=a.SHA, visitor=evidence(visit), fields=[[o,d,table(d)] for o,d in zip(offsets,tables)],
           records=[], prior=[], helpers={}, controls={})
bad = model('4')[0][1]
if not (len(bad) == 491):
    raise AssertionError()
doc['controls']['four_cgu'] = [len(bad),sha(bad)]
bodies = b''
for profile, size, groups in [('16',376,GROUPS[:1]),('joined',286,GROUPS[1:])]:
    (name, code, fields, frame), syms = model(profile)
    if not (len(code) == size and len(fields) == 10):
        raise AssertionError()
    offsets_code = syms['offsets'][0]
    if not ([struct.unpack_from('<I', offsets_code,k)[0] for k in (6,14,22,30,38)] == offsets):
        raise AssertionError()
    rows = [dict(offset=k,width=4,kind=kind,addend=add) for k,kind,_,add in fields]
    peers = [v for v,x in t.fdes.items() if x['end']-v == size]
    matches = sorted(v for v in peers if compare(code,t.body(v),rows)['relocation_qualified'])
    if not (matches == sorted(v for _,pairs in groups for _,v in pairs)):
        raise AssertionError()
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
            if not (result['relocation_qualified'] and not result['raw_equal']):
                raise AssertionError()
            if not (not compare(bytes([code[0]^1])+code[1:],native,rows)['relocation_qualified']):
                raise AssertionError()
            links = []
            if not (list(edges(v).values()) == destinations):
                raise AssertionError()
            for (k,kind,symbol,add),dst in zip(fields,destinations,strict=True):
                ins,actual = refs(t,v,native)[k]
                if not (actual == dst and add == -4 and code[k:k+4] == bytes(4)):
                    raise AssertionError()
                if not (roles[dst] in symbol and kind == (9 if dst == FREE else 4)):
                    raise AssertionError()
                if dst in (first,second):
                    helper,elf,sec,pos = syms[symbol]
                    doc['helpers'][hex(dst)] = dict(**evidence(dst),symbol=symbol,source_length=len(helper),
                                                    source_sha256=sha(helper),edges=edges(dst))
                    if len(helper)==len(t.body(dst)):
                        sub = [dict(offset=h-pos,width=4,kind=kind_,addend=add_) for h,(kind_,sym_,add_) in
                               sorted(elf.relocations(sec).items()) if pos<=h<pos+len(helper)]
                        hr = compare(helper,t.body(dst),sub)
                        if not (hr['relocation_qualified']):
                            raise AssertionError()
                        if not ([row['offset'] for row in sub] == list(edges(dst))):
                            raise AssertionError()
                        doc['helpers'][hex(dst)].update(comparison=hr,source_hex=helper.hex(),relocations=sub)
                mutant = bytearray(native)
                mutant[k] ^= 1
                if not (compare(code,mutant,rows)['relocation_qualified'] and refs(t,v,mutant)[k][1] != dst):
                    raise AssertionError()
                links.append([hex(ins.address),ins.bytes.hex(),symbol,hex(dst)])
            uw_target = image.frame(v)
            if not (set(uw.differences(frame,uw_target)) <= {'cfa','personality'}):
                raise AssertionError()
            if not (frame['personality']=='rust_eh_personality' and uw_target['personality']=='0x5cad7b0'):
                raise AssertionError()
            end = uw.program_end(frame['cfa'])
            if not (end == uw.program_end(uw_target['cfa'])):
                raise AssertionError()
            if not (frame['cfa'][:end] == uw_target['cfa'][:end]):
                raise AssertionError()
            if not (not any(frame['cfa'][end:]) and not any(uw_target['cfa'][end:])):
                raise AssertionError()
            if not (frame['lsda']==uw_target['lsda'] and 'range' in uw.differences(dict(frame,range=size-1),uw_target)):
                raise AssertionError()
            slots = [s for s,x in t.relative.items() if x == v]
            if not (slots == ([0x648dee8] if v == 0x44e13c0 else [])):
                raise AssertionError()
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
                if not (name not in result):
                    raise AssertionError()
                result[name] = (e, sec, pos, n)
    return result


def location(e, sym, dst):
    # PC32 to Location, whose first word has an absolute relocation to the path.
    _, _, sec, pos, _ = e.syms[sym]
    kind, label, add = e.relocations(sec)[pos]
    _, _, buf, off, _ = e.syms[label]
    info = e.section(sec)[pos+8:pos+24]
    if not (kind == 1 and info == t.read(dst+8,16)):
        raise AssertionError()
    n, line, column = struct.unpack('<QII', info)
    path = e.section(buf)[off+add:off+add+n]
    if not (len(path) == n and path == t.read(t.relative[dst],n)):
        raise AssertionError()
    return [path.decode(), line, column]


DEQUE, GUARD, ROW, ITER = 0x458ea60, 0x4532b50, 0x452d280, 0x39077c0
PANIC, UNWRAP = 0x64df4c0, 0x64df830
if not (t.relative[PANIC] == 0x1680cab and t.relative[UNWRAP] == 0x1680c10):
    raise AssertionError()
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
if not (not any(n == 841 for e,sec,pos,n in negative.values())):
    raise AssertionError()
if not (any(n == 918 and 'VecDeque' in name for name,(_,_,_,n) in negative.items())):
    raise AssertionError()
doc['controls']['two_cgu'] = {'drop_in_place_vecdeque':918, 'deque_drop_841':False}
print('2 CGUs: 918-byte drop_in_place, no 841-byte body')
root, = [name for name,(_,_,_,n) in objects4.items() if 'VecDeque' in name and n==841]
symbols = {DEQUE:root}
doc['chain'] = []
for v in (DEQUE,GUARD,ROW,ITER):
    name = symbols[v]
    e,sec,pos,n = objects4[name]
    native = t.body(v)
    if not (len(native) == n):
        raise AssertionError()
    code = e.body(sec,pos,n)[0]
    fields = [(k-pos,kind,sym,add) for k,(kind,sym,add) in sorted(e.relocations(sec).items()) if pos<=k<pos+n]
    rows = [dict(offset=k,width=4,kind=kind,addend=add) for k,kind,sym,add in fields]
    lengths = [x for x,r in t.fdes.items() if r['end']==x+n]
    matches = sorted(x for x in lengths if compare(code,t.body(x),rows)['relocation_qualified'])
    if not (matches == peers[v]):
        raise AssertionError()
    result = compare(code,native,rows)
    if not (not result['raw_equal'] and result['relocation_qualified']):
        raise AssertionError()
    if not (not compare(bytes([code[0]^1])+code[1:],native,rows)['relocation_qualified']):
        raise AssertionError()
    operands = refs(t,v,native)
    if not (list(operands) == [k for k,*_ in fields]):
        raise AssertionError()
    links = []
    for (k,kind,sym,add),dst in zip(fields,expected[v],strict=True):
        ins,actual = operands[k]
        symbol = e.symbol(sym)
        if not (actual == dst and add == -4 and code[k:k+4] == bytes(4)):
            raise AssertionError()
        link = dict(site=hex(ins.address), instruction=ins.bytes.hex(), symbol=symbol, destination=hex(dst))
        if dst in expected:
            if not (kind == 4 and symbols.setdefault(dst,symbol) == symbol):
                raise AssertionError()
        elif dst in slots:
            if not (kind == 9 and slots[dst] in symbol):
                raise AssertionError()
            link['through_slot'] = hex(t.relative[dst])
        elif dst == RESUME:
            if not (kind == 4 and symbol == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (kind == 2):
                raise AssertionError()
            link['location'] = location(e,sym,dst)
        mutant = bytearray(native)
        mutant[k] ^= 1
        if not (compare(code,mutant,rows)['relocation_qualified'] and refs(t,v,mutant)[k][1] != dst):
            raise AssertionError()
        links.append(link)
    frame, target = e.frame(sec,pos), image.frame(v)
    diffs = uw.differences(frame,target)
    if not (set(diffs) <= {'personality','cfa'}):
        raise AssertionError()
    if 'personality' in diffs:
        if not (frame['personality']=='rust_eh_personality' and target['personality']=='0x5cad7b0'):
            raise AssertionError()
    end = uw.program_end(frame['cfa'])
    if not (end == uw.program_end(target['cfa'])):
        raise AssertionError()
    if not (frame['cfa'][:end] == target['cfa'][:end]):
        raise AssertionError()
    if not (not any(frame['cfa'][end:]) and not any(target['cfa'][end:])):
        raise AssertionError()
    if not ('range' in uw.differences(dict(frame,range=n-1),target)):
        raise AssertionError()
    copies = [dict(**evidence(x),edges=edges(x)) for x in matches]
    entry = dict(**evidence(v),symbol=name,source_body_sha256=sha(code),relocations=rows,
                 comparison=result,bindings=links,frame=target,source_frame=frame,copies=copies)
    if v == GUARD:
        if not ('Dropper' in name):
            raise AssertionError()
        alias, = [s for s in objects4 if 'u5b$row..Row$u5d' in s]
        other,section,offset,size = objects4[alias]
        if not (other.body(section,offset,size)[0] == code):
            raise AssertionError()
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
    if not ((HERE/fn).read_bytes()==data):
        raise AssertionError()
