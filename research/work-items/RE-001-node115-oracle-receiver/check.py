"""RE-001 #3929. Resolve two of the five unassigned descriptor drops."""
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0, 'research/work-items/RE-001-node115-bound-fields')
from rebuild import ROOTS, Target, a, compare, refs, sha, uw

HERE = Path(__file__).resolve().parent
if not (__debug__ and sys.argv[3:] in ([], ['--write'])):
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
ROOT, OPTION, INNER = 0x44e2170, 0x3d115f0, 0x3d0bff0
SLICE, ITEM, TREE = 0x4532720, 0x4531d90, 0x39371d0
ITERS = [0x3905a40,0x3910260,0x39109c0,0x3906900,0x3906900,
         0x3908620,0x3908620,0x3908620,0x39109c0]
LANDING = [0x44e4a10,0x44e4e40,0x44e4630,0x44df170,0x44dee30,
           0x44dd350,0x44def00,0x44def00,0x44e4630]
TWIN = 0x3d91d30
OTHER = [0x3d956d0,0x3d96430,0x3d951b0,0x3d86770,0x3d85c50,
         0x3d81e50,0x3d85f50,0x3d85f50,0x3d951b0]
NEXT = 0x3904b80
roles = {FREE:'_rjem_sdallocx', PANIC:'panic_in_cleanup', RESUME:'_Unwind_Resume',
         TREE:'field..Collection', SLICE:'field..Item', ITEM:'field..Item', INNER:'token..Annotation'}
roles.update(dict.fromkeys(ITERS+[NEXT], 'dying_next'))
roles.update(dict.fromkeys(LANDING+OTHER, 'drop_in_place'))
PARENTS = [0x302d8a0,0x3f40580,0x44e2fc0]
symbols = {}
doc = dict(target_sha256=a.SHA, descriptors=[], records=[], prior=[], gaps=[])


def edges(v):
    return refs(t,v,t.body(v))


def table(d):
    return [t.relative.get(d+8*i,x) for i,x in enumerate(struct.unpack('<5Q',t.read(d,40)))]


for parent,index,off,d,n,drop in [(0x4504270,2,328,0x648df38,432,ROOT),
                                   (0x3d1d470,12,128,0x64785d0,112,OPTION)]:
    if not (ROOTS[hex(parent)]['fields'][index][:5] == [off,hex(d),n,8,hex(drop)]):
        raise AssertionError()
    if not (table(d)[:3] == [drop,n,8]):
        raise AssertionError()
    ins, = [ins for ins,x in edges(parent).values() if x==d]
    if not ([k for k,x in t.relative.items() if x==drop] == [d]):
        raise AssertionError()
    print(hex(parent),hex(ins.address),off,hex(d),n,hex(drop))
    doc['descriptors'].append(dict(parent=hex(parent),site=hex(ins.address),load=ins.bytes.hex(),
                                   offset=off,address=hex(d),entries=list(map(hex,table(d)))))
caller = 0x44e2fc0
if not (t.body(caller)[28:35].hex()=='488dbb48010000' and edges(caller)[0x24][1]==ROOT):
    raise AssertionError()
doc['prefix'] = t.body(caller)[:40].hex()
if not (table(0x648df38)[3] == 0x3918770):
    raise AssertionError()
for visit,tables,offsets,sizes in [
    (0x3918770,[0x646a920,0x646e1d8,0x646f0d0,0x646f0f8,0x646f120,0x646f148,0x646f170,0x646f198],
     [0,400,24,176,240,272,304,336,368],[24,32,152,64,32,32,32,32,32]),
    (0x364c610,[0x6467880,0x64678a8,0x64678d0,0x64678f8],[0,32,64,120],[32,32,56,32])
]:
    if not ([x for _,x in edges(visit).values()][:-1]==tables):
        raise AssertionError()
    proj = [0]
    for i in t.disassemble(visit,t.body(visit)):
        if i.mnemonic=='lea' and ', [rdi + ' in i.op_str:
            proj.append(i.operands[1].mem.disp)
        if i.mnemonic=='add' and i.op_str.startswith('rdi, '):
            proj.append(i.operands[1].imm)
    if not (proj==offsets):
        raise AssertionError()
    if visit==0x3918770:
        if not (t.body(visit)[0xb4:0xbc].hex()=='48898c2480000000'):
            raise AssertionError()
        tables.insert(7,tables[6])
    if not ([table(d)[1] for d in tables]==sizes):
        raise AssertionError()
    doc[hex(visit)]=[[o,hex(d),list(map(hex,table(d)))] for o,d in zip(proj,tables)]
if not (table(0x646f0d0)[3]==0x364c610):
    raise AssertionError()


def load(folder,crate):
    result = {}
    for path in sorted(folder.glob(f'{crate}.{crate}.*.rcgu.o')):
        if crate=='optional' and b'Option$LT$optional..token..Annotation' not in path.read_bytes():
            continue
        e = uw.Object(path.read_bytes())
        for names,sec,pos,n in e.functions():
            for name in names:
                if crate=='optional' and 'optional..token..Annotation' not in name:
                    continue
                if not (name not in result):
                    raise AssertionError()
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
        if d==INNER:
            if not (e.syms[s][2:4]==objects[inner][1:3]):
                raise AssertionError()
            sym = inner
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
    if v in PARENTS or v in (ROOT,TWIN,OPTION):
        if not (bound==[v] and sorted(matches)==(PARENTS if v in PARENTS else [v] if v==OPTION else [TWIN,ROOT])):
            raise AssertionError()
        print('matches',list(map(hex,matches)),'bound',list(map(hex,bound)))
    print(hex(v),len(code),'raw',result['raw_equal_bytes'],'fixed',result['non_relocation_bytes'],
          'fields',len(rel),'peers',len(peers),'matches',len(matches),'same bindings',len(bound))
    row = dict(start=v,end=v+len(code),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
               source_body_sha256=sha(code),symbol=symbol,comparison=result,relocations=fields,
               bindings=links,frame=target,source_frame=frame,peers=len(peers),fixed_matches=matches,bound=bound)
    if v in PARENTS or v in (ROOT,TWIN,OPTION):
        row['source_offset']=1871 if v in PARENTS else 0 if v==TWIN else len(bodies)
        if v in PARENTS[1:]:
            if not (bodies[1871:]==code):
                raise AssertionError()
        elif v==TWIN:
            if not (bodies==code):
                raise AssertionError()
        else:
            bodies.extend(code)
        doc['records'].append(row)
    else:
        row['source_hex']=code.hex()
        doc['prior'].append(row)


bodies = bytearray()
objects = load(Path(sys.argv[1])/'16','field')
root, = [s for s in objects if 'field..State' in s]
bad = load(Path(sys.argv[1])/'4','field')[root][-1]
if not (len(bad)==1768):
    raise AssertionError()
doc['control'] = [len(bad),sha(bad)]
expected = [FREE,TREE,SLICE,SLICE,FREE]+[d for it in ITERS for d in (FREE,it)]
check(ROOT,root,expected+[SLICE,FREE,PANIC]+LANDING+[RESUME,PANIC,PANIC])
check(TWIN,root,expected+[SLICE,FREE,PANIC]+OTHER+[RESUME,PANIC,PANIC])
if not (not any(x==TWIN for x in t.relative.values())):
    raise AssertionError()
for p,sites,dest in [(0x3d93110,[0x3d93226,0x3d9347e],TWIN),
                     (caller,[0x44e2fe3,0x44e31ff],ROOT),
                     (0x446c200,[0x4470cbc,0x4471eab],ROOT),
                     (0x447edf0,[0x447f900],ROOT)]:
    if not ([i.address for i,d in edges(p).values() if d==dest]==sites):
        raise AssertionError()
    if p in (caller,0x3d93110):
        if not (all(t.body(p)[s-p-7:s-p].hex()=='488dbb48010000' for s in sites)):
            raise AssertionError()
    doc[hex(p)]=dict(end=t.fdes[p]['end'],sites=list(map(hex,sites)),destination=hex(dest),sha256=sha(t.body(p)))
for v,it in dict(zip(LANDING+OTHER,ITERS*2,strict=True)).items():
    check(v,symbols[v],[FREE,it])
check(SLICE,symbols[SLICE],[FREE,NEXT,ITEM,RESUME,PANIC])
check(ITEM,symbols[ITEM],[FREE,NEXT])
for v in sorted(set(ITERS+[TREE,NEXT])):
    helper = objects[symbols[v]][-1]
    native = t.body(v)
    if not (len(helper)!=len(native)):
        raise AssertionError()
    print('gap',hex(v),len(helper),len(native))
    doc['gaps'].append(dict(start=v,target_size=len(native),source_size=len(helper),
                            source_sha256=sha(helper),target_sha256=sha(native)))
objects = load(Path(sys.argv[2]),'optional')
wrapper, = [s for s in objects if 'Option$LT$optional..token..Annotation' in s]
inner, = [s for s in objects if 'place$LT$optional..token..Annotation' in s]
check(OPTION,wrapper,[INNER])
check(INNER,inner,[FREE]*5)
objects = load(Path(sys.argv[1])/'parent-16','parent')
parent, = [s for s in objects if 'parent..State' in s]
control = load(Path(sys.argv[1])/'parent-2','parent')[parent][-1]
if not (len(control)==478):
    raise AssertionError()
doc['parent_control'] = [len(control),sha(control)]
x,y,tree,setdrop = 0x390e190,0x390d330,0x39340c0,0x392e0b0
roles.update({x:'dying_next',y:'dying_next',tree:'BTreeMap',setdrop:'BTreeMap'})
fields = ROOTS['0x4504270']['fields']
if not ([(r[0],r[2]) for r in fields if r[4]!='0x0']==[
    (0,96),(96,232),(328,432),(760,32),(1224,24),(792,32),(824,32),(856,32),(888,304)]):
    raise AssertionError()
for v,meta,users,oracle,tail,small,last,sites in [
    (0x302d8a0,0x3026520,0x302cd20,0x302c6a0,0x3025900,0x3004f20,0x3030d30,
     [(0x3274e70,0x3279c4d),(0x3274e70,0x3279d89)]),
    (0x3f40580,0x3f39080,0x3f3f930,0x3f3f360,0x3f385a0,0x3f1f5a0,0x3f43790,
     [(0x3f21ed0,0x3f21f0b),(0x407a530,0x407c924)]),
    (0x44e2fc0,0x44e13c0,0x44e28e0,ROOT,0x44e0e10,0x44ddc90,0x44e4740,
     [(0x4469de0,0x446a7f3)])
]:
    roles.update(dict.fromkeys([meta,users,oracle,tail],'parent..Block'))
    roles.update({small:'parent..M',last:'parent..M'})
    order = [meta,users,oracle,FREE,x,y]+[tree,FREE]*3+[tail,users,oracle,small,setdrop,last,last,last,tail,RESUME,PANIC]
    check(v,parent,order)
    incoming = []
    for src,site in sites:
        ins,d = edges(src)[site-src+1]
        if not (d==v and ins.address==site and ins.mnemonic in ('call','jmp')):
            raise AssertionError()
        incoming.append([hex(src),hex(t.fdes[src]['end']),hex(site),ins.bytes.hex()])
    doc['records'][-1]['incoming']=incoming
    check(small,symbols[small],[FREE,x])
    check(last,symbols[last],[tree,FREE])
    for dst in (meta,users,oracle,tail):
        model = objects[symbols[dst]][-1]
        if not (len(model)!=len(t.body(dst))):
            raise AssertionError()
        doc['gaps'].append(dict(start=dst,target_size=len(t.body(dst)),source_size=len(model),
                                source_sha256=sha(model),target_sha256=sha(t.body(dst))))
check(setdrop,symbols[setdrop],[y])
for dst in (x,y,tree):
    model = objects[symbols[dst]][-1]
    print('parent helper',hex(dst),len(model),len(t.body(dst)))
    doc['gaps'].append(dict(start=dst,target_size=len(t.body(dst)),source_size=len(model),
                            source_sha256=sha(model),target_sha256=sha(t.body(dst))))
e,sec,pos,code = objects[symbols[tree]]
mask = [dict(offset=k-pos,width=4,kind=kind,addend=add)
        for k,(kind,sym,add) in sorted(e.relocations(sec).items()) if pos<=k<pos+len(code)]
result = compare(code,t.body(tree),mask)
if not (result['equal_non_relocation_bytes']==807 and not result['relocation_qualified']):
    raise AssertionError()
doc['gaps'][-1].update(source_hex=code.hex(),comparison=result,relocations=mask)
for file,data in [('bodies.bin',bodies),('census.json',json.dumps(doc,indent=2,default=bytes.hex).encode()+b'\n')]:
    if sys.argv[3:]:
        (HERE/file).write_bytes(data)
    if not ((HERE/file).read_bytes()==data):
        raise AssertionError()
