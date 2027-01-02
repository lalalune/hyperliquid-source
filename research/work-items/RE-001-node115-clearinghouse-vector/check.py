"""RE-001 #3929. Follow the vector result through the 0x647a010 descriptor."""
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0, 'research/work-items/RE-001-node115-bound-fields')
from rebuild import ROOTS, Target, a, compare, refs, sha, uw

HERE = Path(__file__).resolve().parent
if not (__debug__ and sys.argv[2:] in ([], ['--write'])):
    raise AssertionError()
t = Target()
if not (sha(t.data) == a.SHA):
    raise AssertionError()
print('Linux x86-64 #115', a.SHA)
image = uw.Image(t.data)
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
if not (t.relative[FREE] == 0x635de30 and t.relative[PANIC] == 0x1680cab):
    raise AssertionError()
if not (a.imports(t)[RESUME] == '_Unwind_Resume'):
    raise AssertionError()
ROW, RESULT, IO = 0x3d93110, 0x3f28f40, 0x3f38b20
QUEUE, ITER, NEXT = 0x458ea60, 0x393dd50, 0x39077c0
ITEM, GUARD = 0x452d280, 0x4532b50
USERS, ORACLE, TAIL = 0x3d92660, 0x3d91d30, 0x3d8d980
X,Y,TREE,SET = 0x390e190,0x390d330,0x39340c0,0x392e0b0
SMALL, LAST = 0x3d83ba0,0x3d95330
roles = {FREE:'_rjem_sdallocx', PANIC:'panic_in_cleanup', RESUME:'_Unwind_Resume',
         ROW:'parent..State', IO:'std..io..error..Error', QUEUE:'VecDeque', ITER:'IntoIter',
         X:'dying_next', Y:'dying_next', TREE:'BTreeMap', SET:'BTreeMap', SMALL:'parent..M',
         LAST:'parent..M', NEXT:'dying_next', ITEM:'parent..Item', GUARD:'VecDeque'}
roles.update(dict.fromkeys([USERS,ORACLE,TAIL], 'parent..Block'))
symbols = {}
bodies = bytearray()
doc = dict(target_sha256=a.SHA, records=[], prior=[], gaps=[])


def edges(v):
    return refs(t,v,t.body(v))


def load(case):
    result = {}
    for path in sorted((Path(sys.argv[1])/case).glob('parent.parent.*.rcgu.o')):
        e = uw.Object(path.read_bytes())
        for names,sec,pos,n in e.functions():
            for name in names:
                if name in result:
                    if not ('parent..M' in name and result[name][-1]==e.body(sec,pos,n)[0]):
                        raise AssertionError()
                    # Both CGUs carry local helpers. Use the defining CGU
                    # of the promoted row symbol referenced by Result.
                    if not any('parent..State$GT$17h' in k and '.llvm.' in k
                               for names0,_,_,_ in e.functions() for k in names0):
                        continue
                result[name] = e,sec,pos,e.body(sec,pos,n)[0]
    return result


def check(v,symbol,expected):
    e,sec,pos,code = objects[symbol]
    native = t.body(v)
    if not (len(code)==len(native)):
        raise AssertionError()
    rel = {k-pos:r for k,r in sorted(e.relocations(sec).items()) if pos<=k<pos+len(code)}
    observed = edges(v)
    if not (list(rel)==list(observed)):
        raise AssertionError()
    fields,links = [],[]
    for (k,(kind,s,add)),d in zip(rel.items(),expected,strict=True):
        ins,dst = observed[k]
        sym = e.symbol(s)
        if not (dst==d and roles[d] in sym and add==-4 and code[k:k+4]==bytes(4)):
            raise AssertionError()
        if not (kind==(9 if d in (FREE,PANIC) else 4)):
            raise AssertionError()
        if not (symbols.setdefault(d,sym)==sym):
            raise AssertionError()
        fields.append(dict(offset=k,width=4,kind=kind,addend=add))
        links.append(dict(site=hex(ins.address),instruction=ins.bytes.hex(),destination=hex(d),symbol=sym))
    result = compare(code,native,fields)
    if not (result['relocation_qualified']):
        raise AssertionError()
    if not (not compare(bytes([code[0]^1])+code[1:],native,fields)['relocation_qualified']):
        raise AssertionError()
    for k in rel:
        bad = bytearray(native)
        bad[k] ^= 1
        if not (compare(code,bad,fields)['relocation_qualified']):
            raise AssertionError()
        if not (refs(t,v,bad)[k][1]!=observed[k][1]):
            raise AssertionError()
    frame,target = e.frame(sec,pos),image.frame(v)
    if not (set(uw.differences(frame,target)) <= {'cfa','personality'}):
        raise AssertionError()
    if not ((frame['personality'],target['personality']) in [(None,None),('rust_eh_personality','0x5cad7b0')]):
        raise AssertionError()
    end = uw.program_end(frame['cfa'])
    if not (end==uw.program_end(target['cfa']) and frame['cfa'][:end]==target['cfa'][:end]):
        raise AssertionError()
    if not (not any(frame['cfa'][end:]) and not any(target['cfa'][end:])):
        raise AssertionError()
    if not ('range' in uw.differences(dict(frame,range=len(code)-1),target)):
        raise AssertionError()
    peers = [x for x,r in t.fdes.items() if r['end']==x+len(code)]
    matches = [x for x in peers if compare(code,t.body(x),fields)['relocation_qualified']]
    bound = [x for x in matches if [d for _,d in edges(x).values()]==expected]
    if not (v in bound):
        raise AssertionError()
    print(hex(v),len(code),'raw',result['raw_equal_bytes'],'fixed',result['non_relocation_bytes'],
          'fields',len(rel),'peers',len(peers),'matches',len(matches),'same bindings',len(bound))
    row = dict(start=v,end=v+len(code),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
               source_body_sha256=sha(code),symbol=symbol,comparison=result,relocations=fields,
               bindings=links,frame=target,source_frame=frame,peers=len(peers),fixed_matches=matches,bound=bound)
    if v in (RESULT,ROW):
        if not (bound == [v]):
            raise AssertionError()
        row['source_offset'] = len(bodies)
        bodies.extend(code)
        doc['records'].append(row)
    else:
        row['source_hex'] = code.hex()
        doc['prior'].append(row)
    return fields


objects = load('vector')
result, = [s for s in objects if 'result..Result' in s and 'serde_json..error..Error' in s]
fields = check(RESULT,result,[FREE,ROW,IO,FREE,ROW,FREE,RESUME,PANIC])
control = load('control')[result][-1]
code = objects[result][-1]
delta = [i for i,(a0,b0) in enumerate(zip(code,control,strict=True)) if a0!=b0]
if not (delta==[136] and (code[136],control[136])==(0x8b,0x8d)):
    raise AssertionError()
negative = compare(control,t.body(RESULT),fields)
if not (not negative['relocation_qualified']):
    raise AssertionError()
doc['control'] = dict(source_hex=control.hex(),comparison=negative)
print('control',negative['equal_non_relocation_bytes'],negative['non_relocation_bytes'])
row = symbols[ROW]
if not ('.llvm.' in row):
    raise AssertionError()
if not (objects[row][-1]==objects[row.split('.llvm.')[0]][-1]):
    raise AssertionError()
check(ROW,row,[FREE,FREE,QUEUE,FREE,ITER,FREE,USERS,ORACLE,FREE,X,Y]+[TREE,FREE]*3+
      [TAIL,FREE,FREE,USERS,ORACLE,SMALL,SET,LAST,LAST,LAST,TAIL,RESUME,PANIC])
for local in (SMALL,LAST):
    if not (objects[symbols[local]][0] is objects[row][0]):
        raise AssertionError()
check(SMALL,symbols[SMALL],[FREE,X])
check(LAST,symbols[LAST],[TREE,FREE])
check(SET,symbols[SET],[Y])
check(QUEUE,symbols[QUEUE],[FREE,FREE,NEXT]*2+[ITEM,PANIC,ITEM,GUARD,RESUME,PANIC,PANIC])
check(ITEM,symbols[ITEM],[FREE,FREE,NEXT])
check(GUARD,symbols[GUARD],[FREE,FREE,NEXT,ITEM,RESUME,PANIC])
for dst in (IO,USERS,ORACLE,TAIL,ITER,X,Y,TREE,NEXT):
    model = objects[symbols[dst]][-1]
    target = t.body(dst)
    if not (len(model)!=len(target)):
        raise AssertionError()
    print('gap',hex(dst),len(model),len(target))
    doc['gaps'].append(dict(start=dst,target_size=len(target),source_size=len(model),
                            source_sha256=sha(model),target_sha256=sha(target)))
d = 0x647a010
if not ([k for k,v in t.relative.items() if v in (RESULT,ROW)]==[d]):
    raise AssertionError()
descriptor = [t.relative.get(d+8*i,x) for i,x in enumerate(struct.unpack('<5Q',t.read(d,40)))]
if not (descriptor == [ROW,1296,8,0x4504270,0x43d1030]):
    raise AssertionError()
ins,dest = edges(0x3d67690)[0x74]
if not (ins.address==0x3d67701 and dest==d):
    raise AssertionError()
fields = ROOTS['0x4504270']['fields']
if not ([(r[0],r[2]) for r in fields if r[4]!='0x0']==[
    (0,96),(96,232),(328,432),(760,32),(1224,24),(792,32),(824,32),(856,32),(888,304)]):
    raise AssertionError()
doc['descriptor'] = dict(slot=hex(d),words=list(map(hex,descriptor)),site=hex(ins.address),load=ins.bytes.hex())
print(hex(ins.address),hex(d),list(map(hex,descriptor)))
# A rel32 byte scan only proposes sites. Confirm each by decoding from the FDE.
import bisect
import io
import re
from elftools.elf.elffile import ELFFile
text = ELFFile(io.BytesIO(t.data)).get_section_by_name('.text')
base = text['sh_addr']
buf = text.data()
starts = sorted(t.fdes)
incoming = {ROW:[],RESULT:[]}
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
    pair = edges(src).get(site+1-src)
    if pair is None or pair[0].address!=site or pair[0].mnemonic not in ('call','jmp'):
        continue
    if not (pair[1]==dst):
        raise AssertionError()
    prefix = t.body(src)[max(0,site-src-12):site-src+5]
    incoming[dst].append([hex(src),hex(t.fdes[src]['end']),hex(site),prefix.hex()])
    if dst==ROW:
        if not (struct.pack('<I',1296) in prefix[:-5]):
            raise AssertionError()
for dst,rows in incoming.items():
    callers = {r[0] for r in rows}
    print('incoming',hex(dst),len(callers),len(rows))
    if not ((len(callers),len(rows))==((17,38) if dst==ROW else (1,2))):
        raise AssertionError()
if not ([r[2] for r in incoming[RESULT]]==['0x3fcf648','0x3fcf657']):
    raise AssertionError()
if not ({d for _,d in edges(0x3fcf3f0).values()} >= {0x38b1700,0x3ef3560,IO,ROW,RESULT}):
    raise AssertionError()
doc['incoming'] = {hex(k):v for k,v in incoming.items()}
for file,data in [('bodies.bin',bodies),('census.json',json.dumps(doc,indent=2,default=bytes.hex).encode()+b'\n')]:
    if sys.argv[2:]:
        (HERE/file).write_bytes(data)
    if not ((HERE/file).read_bytes()==data):
        raise AssertionError()
