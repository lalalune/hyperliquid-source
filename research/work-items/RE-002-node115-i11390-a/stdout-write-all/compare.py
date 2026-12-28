"""Place the published StdoutLock writer from independent callee and data records."""
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path

root = Path(__file__).resolve().parent.parent
prior = root/'stdio-guard-dispatch'
with redirect_stdout(StringIO()) as log:
    env = run_path(str(prior/'compare.py'))
require, digest, record, word, delta, compare, body, symbol, section = (
    env[k] for k in 'require digest record word delta compare body symbol section'.split())
elf, node, slots, frames, sections, refs, buf, rel, writers = (
    env[k] for k in 'elf node slots frames sections refs buf rel writers'.split())
require(log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',digest(node),'baseline',digest(log.getvalue().encode()))
print('libstd',digest(env['ctx']['env']['data']))
got = elf.get_section_by_name('.got')
data = elf.get_section_by_name('.data.rel.ro')
ro = elf.get_section_by_name('.rodata')


def linked(pc, packet):
    d = root.parent/('RE-002-node115-'+packet+'-link')
    index = json.loads((d/'linked-comparison.json').read_bytes())
    require(index['target_sha256']==digest(node))
    r, = [r for r in index['records'] if r['id'].endswith('-'+format(pc,'x'))]
    k = r['offset']
    t = body(pc)
    require(r['sha256']==digest(t))
    compare(t,(d/'linked-code.bin').read_bytes()[k:k+len(t)],[0,-1])
    name = r['source_symbol'] if 'source_symbol' in r else r['builds'][0]['symbol']
    print('LINK',packet,r['id'],name,len(t),digest(t))
    return name.split('.llvm.')[0]


def indirect(pc):
    lo = got['sh_addr']
    a, = [k for k,v in writers.items() if lo<=k<lo+got['sh_size'] and v==pc]
    print('GOT RELATIVE',hex(a),hex(pc))
    return a


def location(i):
    raw = sections[i].data()
    r, = rel[i].iter_relocations()
    require(len(raw)==24 and r['r_offset']==0 and r['r_info_type']==1)
    n = word(raw,8)
    j = r['r_addend']
    path = sections[section(r)].data()[j:j+n]
    area = data.data()
    hits = []
    k = area.find(raw)
    while k>=0:
        a = data['sh_addr']+k
        v = writers.get(a,0)
        if v and node[v:v+n]==path:
            hits.append(a)
        k = area.find(raw,k+1)
    a, = hits
    compare(node[writers[a]:writers[a]+n],path,[0,-1])
    compare(area[a-data['sh_addr']:][:24],raw,[0,8,16,20])
    print('LOCATION',i,hex(a),raw.hex(),hex(writers[a]),path.decode(),word(raw,16),word(raw,20))
    return a


def frame(pc,i):
    o, = [k-8 for k,r in refs.items() if symbol(r)['st_shndx']==i]
    require(section(refs[o+8])==i and refs[o+8]['r_addend']==0)
    s = record(buf,o)
    f = frames[pc]
    a,b,l = f['fde'],f['cie'],f['lsda']
    require(word(s,12)==len(body(pc)) and s[16]==(4 if l else 0))
    pred = s[:4]+delta(a+4-b)+delta(pc-a-8)+s[12:]
    if l:
        r = refs[o+17]
        require(r['r_info_type']==2 and r['r_addend']==0)
        table = sections[section(r)].data()
        compare(node[l:l+len(table)],table,[0,4,-1])
        print('LSDA',hex(l),table.hex())
        pred = pred[:17]+delta(l-a-17)+pred[21:]
    compare(record(node,a),pred,[4,8,12,17,-1])
    print('FDE',hex(o),hex(a),hex(b),s.hex(),pred.hex())


def place(pc,i,bindings):
    raw = sections[i].data()
    t = body(pc)
    pred = bytearray(raw)
    require(len(t)==len(raw))
    seen = set()
    for r in rel[i].iter_relocations():
        k = r['r_offset']
        key = section(r) if section(r)!='SHN_UNDEF' else symbol(r).name
        kind,a = bindings[key]
        require(r['r_info_type']==kind and r['r_addend']==-4 and pred[k:k+4]==bytes(4))
        pred[k:k+4] = delta(a-pc-k-4)
        require(t[k:k+4]!=delta(a+8-pc-k-4))
        print('FIELD',hex(pc),k,kind,key,hex(a))
        seen.add(k)
    compare(t,pred,[0,-1,*sorted(seen)])
    print('BODY',hex(pc),hex(frames[pc]['end']),sections[i].name,raw.hex(),t.hex(),
          digest(t),'raw',sum(x==y for x,y in zip(raw,t)),'placed',len(t))
    frame(pc,i)
    return len(seen)


def writer():
    bindings = {'_Unwind_Resume':(4,0x63f0a50),'memcpy':(9,slots['memcpy'][0]),
                3845:(2,location(3845)),3753:(2,location(3753))}
    require(len(slots['memcpy'])==1)
    literal = sections[2946].data()
    prefix = sections[2942].data()+sections[2943].data()
    context = prefix+literal+sections[2947].data()
    require(ro.data().count(literal)>1 and ro.data().count(context)==1)
    bindings[2946] = (2,ro["sh_addr"]+ro.data().index(context)+len(prefix))
    print("LITERAL",literal.hex(),"hits",ro.data().count(literal),"unique context",context.hex())
    for pc,packet,i in [(0x1681990,'sysroot-call',None),(0x1680b70,'std-assert',None),
                        (0x1680e80,'sysroot-call',None),(0x5c93ad0,'sysroot-call',1103),
                        (0x5ca9820,'sysroot-shared-bindings',2326),(0x5c93b50,'std-vtable',1105)]:
        name = linked(pc,packet)
        if i:
            require(sections[i].name.endswith(name))
        bindings[i or name] = (4,pc) if i==1105 else (9,indirect(pc))
    require('StdoutLock' in sections[2539].name and 'write_all' in sections[2539].name)
    require(place(0x5cab3b0,2539,bindings)==15)
    require(indirect(0x5ca9820)!=indirect(0x5ca5e40))
    print('PASS 421 bytes, 15 fields, 52 frame bytes, 48 LSDA bytes, byte and adjacent address controls')


if __name__=='__main__':
    writer()
