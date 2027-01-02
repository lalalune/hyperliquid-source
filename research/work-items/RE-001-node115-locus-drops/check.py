"""Three Locus drops and the landing pads that disambiguate them."""
from pathlib import Path
import json
import struct
import sys
sys.path.insert(0,'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target,refs,compare,sha,uw,a

if not (__debug__ and sys.argv[2:] in ([],['--write'])):
    raise AssertionError()
here = Path(__file__).resolve().parent
t = Target()
if not (sha(t.data)==a.SHA):
    raise AssertionError()
image = uw.Image(t.data)
print('Linux x86-64 #115',a.SHA)
F,P,R,O = 0x64df4a0,0x64df4c0,0x63f0a50,0x64df520
if not ([t.relative[x] for x in (F,P,O)]==[0x635de30,0x1680cab,0x1681da0]):
    raise AssertionError()
if not (a.imports(t)[R]=='_Unwind_Resume'):
    raise AssertionError()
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
if not ([r['path'] for r in fields]==[f'0.{i}' for i in range(16)]):
    raise AssertionError()
drops = [0,0x3d105e0,0x3d12d90,0x3d0cbb0,0x3cedae0,0,0,0x3cfabf0,
         0x3d0a590,0x3d13400,0,0x3cf0740,0x3d16220,0,0,0x3d0cb10]
sizes = [128,24,1520,400,72,1,1,32,336,24,256,72,32,1,8,64]
for field,size,drop in zip(fields,sizes,drops,strict=True):
    d = int(field['descriptor'],16)
    words = [t.relative.get(d+8*i,x) for i,x in enumerate(struct.unpack('<5Q',t.read(d,40)))]
    if not (words==[drop,size,1 if size==1 else 8,int(field['visit'],16),int(field['create'],16)]):
        raise AssertionError()
    field.update(size=size,drop=hex(drop))
if not (not set(roots).intersection(t.relative.values())):
    raise AssertionError()


def load(units):
    result = {}
    for f in (Path(sys.argv[1])/str(units)).glob('field.field.*.rcgu.o'):
        e = uw.Object(f.read_bytes())
        for syms,sec,pos,n in e.functions():
            for name in syms:
                if not (name not in result):
                    raise AssertionError()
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
    if not (kind==1 and actual.endswith(suffix) and compiled.endswith(suffix)):
        raise AssertionError()
    if not ((line,col)==(x,y)==((2489,9) if d==L else (169,43))):
        raise AssertionError()
    return dict(path_suffix=suffix.decode(),line=line,column=col,target_length=m)


objects = load(16)
units = {row[0] for row in objects.values()}
root, = [s for s in objects if 'field..State' in s]
bad = load(4)[root][-1]
if not (len(bad)==755):
    raise AssertionError()
doc = dict(target_sha256=a.SHA,control=[len(bad),sha(bad)],records=[],prior=[],gaps=[],fields=fields)
symbols = {v:root for v in roots}


def check(v,expected):
    name = symbols[v]
    e,sec,pos,code = objects[name]
    native = t.body(v)
    if not (len(code)==len(native)):
        raise AssertionError()
    rel = {k-pos:r for k,r in sorted(e.relocations(sec).items()) if pos<=k<pos+len(code)}
    observed = refs(t,v,native)
    if not (list(rel)==list(observed)):
        raise AssertionError()
    masks,links = [],[]
    for (k,(kind,s,add)),dst in zip(rel.items(),expected,strict=True):
        ins,d = observed[k]
        sym = e.symbol(s)
        if not (dst==d and add==-4 and code[k:k+4]==bytes(4)):
            raise AssertionError()
        record = dict(site=hex(ins.address),instruction=ins.bytes.hex(),destination=hex(d))
        if d in (L,H):
            if not (kind==2 and ins.mnemonic=='lea'):
                raise AssertionError()
            record.update(location(e,s,d))
        else:
            if not (kind==(9 if d in (F,P,O) else 4)):
                raise AssertionError()
            if not (names[d] in sym and symbols.setdefault(d,sym)==sym):
                raise AssertionError()
            record['symbol']=sym
        masks.append(dict(offset=k,width=4,kind=kind,addend=add))
        links.append(record)
    result = compare(code,native,masks)
    if not (result['relocation_qualified']):
        raise AssertionError()
    if not (not compare(bytes([code[0]^1])+code[1:],native,masks)['relocation_qualified']):
        raise AssertionError()
    for k in rel:
        changed = bytearray(native)
        changed[k]^=1
        if not (compare(code,changed,masks)['relocation_qualified']):
            raise AssertionError()
        if not (refs(t,v,changed)[k][1]!=observed[k][1]):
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
    r = dict(start=v,end=v+len(code),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
             source_body_sha256=sha(code),symbol=name,comparison=result,relocations=masks,
             bindings=links,frame=target,source_frame=frame)
    if v in roots:
        peers = [x for x,row in t.fdes.items() if row['end']==x+len(code)]
        matches = sorted(x for x in peers if compare(code,t.body(x),masks)['relocation_qualified'])
        if not (matches==roots):
            raise AssertionError()
        if not ([x for x in matches if [d for _,d in refs(t,x,t.body(x)).values()]==expected]==[v]):
            raise AssertionError()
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
if not (stores==[(8*j,int(f['compact_offset'],16)) for j,f in enumerate(fields)]):
    raise AssertionError()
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
    if not (pair[1]==dst):
        raise AssertionError()
    prefix = t.body(src)[max(0,site-src-12):site-src+5]
    incoming[dst].append([hex(src),hex(t.fdes[src]['end']),hex(site),prefix.hex()])
for dst, counts in zip(roots,[(5,12),(3,3),(5,10)],strict=True):
    hits = incoming[dst]
    if not ((len({r[0] for r in hits}),len(hits))==counts):
        raise AssertionError()
    print(hex(dst),'callers and sites',*counts)
doc['incoming'] = {hex(k):v for k,v in incoming.items()}
for file,data in [('bodies.bin',objects[root][-1]),('census.json',json.dumps(doc,indent=2,default=bytes.hex).encode()+b'\n')]:
    if sys.argv[2:]:
        (here/file).write_bytes(data)
    if not ((here/file).read_bytes()==data):
        raise AssertionError()
