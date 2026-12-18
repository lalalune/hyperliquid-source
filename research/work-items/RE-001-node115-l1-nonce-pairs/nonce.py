"""Test the unallocated Address to NonceSet destination behind two action-wire residuals."""
import sys
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-insert-questions'))
import compare as q
from compare import (tr, own, check, sha, uw, refs, section, record, read, dest, helper,
                     resolve, data, compare, extract, imported, capstone)
A, P, SEQ, COPIED = 0x4ef04f0, 0x4ab4480, 0x4ed74f0, 0x4ee08d0
SLOTS = {k:v for k,v in q.GOT.items() if k!=0x64df4c0}
SLOTS.update({0x64e6288:('grow_one',0x43bbb80),0x64e6290:('reserve_rehash',0x3ee0ed0),
              0x64df4a0:('_rjem_sdallocx',0x635de30)})
DIRECT = {q.HASH:'Hasher5write',0x5963980:'try_reserve_exact',0x5963800:'13reserve_exact'}


def save(name,buf):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(buf)
    check((HERE/name).read_bytes()==buf,name)
    print(name,sha(buf))


def location(o,y,v,defs):
    u,z = resolve(o,y,defs)
    raw,linked = data(u,z),read(v,24)
    (r,m), = refs(u,section(u,z))
    check(len(raw)==24 and r['r_info_type']==1 and r['r_offset']==0 and r['r_addend'] in (0,181),v)
    ptr = tr.im.relative[v]
    src = data(*resolve(u,m,defs))[r['r_addend']:][:int.from_bytes(raw[8:16],'little')]
    tgt = read(ptr,int.from_bytes(linked[8:16],'little'))
    tail = b'/src/map/core.rs' if b'indexmap' in tgt else b'/src/raw/mod.rs'
    crate = b'indexmap' if b'indexmap' in tgt else b'hashbrown-0.15.2'
    line = int.from_bytes(raw[16:20],'little')
    expected = int.from_bytes(linked[16:20],'little')
    check(all(crate in path and path.endswith(tail) for path in (src,tgt))
          and raw[20:]==linked[20:] and line==expected,hex(v))
    return dict(source=raw.hex(),target=linked.hex(),line=line,target_line=expected,
                addend=r['r_addend'],path=tail.decode(),source_sha256=sha(src),target_sha256=sha(tgt),pointer=hex(ptr))


def run(folder,control):
    ty = 'NonceSetDe' if control else 'NonceSet'
    q.CASES = {A:(ty,P,SEQ,COPIED)}
    f = q.functions(folder)
    o,s,p = f[A]
    if control:
        b,r = extract(o,s)
        check(len(b)!=tr.ends[A]-A,'tree extent')
        return dict(symbol=s.name,source_hex=b.hex(),fields=r)
    defs = tr.find(folder)[2]
    row = record(A,o,s)
    row['unwind'] = q.frame(p,s,A)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    details,seen = {},{}
    for x,(_,y) in zip(row['relocations'],refs(o,section(o,s)),strict=True):
        i,k,name = x['offset'],x['type'],x['symbol']
        v = dest(t,A,i)
        check(x['addend']==-4 and b[i:i+4]==bytes(4) and seen.setdefault(name,v)==v,i)
        if k==2 and v in q.LOC:
            d = location(o,y,v,defs)
        elif k==2:
            c = data(*resolve(o,y,defs))[:16]
            check(v in (0x4522f0,0x4511c0) and c==read(v,16) and '.LCPI' in name,v)
            d = dict(constant=c.hex())
        elif k==9:
            label,fn = SLOTS[v]
            check(tr.im.relative[v]==fn and label in name and (v<0x64e6288 or ty in name),name)
            d = dict(function=hex(fn),end=hex(tr.ends[fn]))
        elif k==4 and name=='_Unwind_Resume':
            check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,name)
            imported(0x64ee178,7,name)
            d = dict(plt=name)
        else:
            check(k==4 and DIRECT[v] in name and b[i-1]==232,name)
            d = q.direct(*helper(o,y,defs),v)
        entry = details.setdefault(hex(v),dict(binding=d,fields=[]))
        check(d==entry['binding'],v)
        entry['fields'].append(i)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,A,i)!=v and compare(b,bad,row['relocations'])['relocation_qualified'],i)
    check(q.LOC|set(SLOTS)|set(DIRECT)|{0x4522f0,0x4511c0,0x63f0a50}==set(seen.values()),'bindings')
    for i in (0,17,len(t)//2,len(t)-5):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,row['relocations'])['non_relocation_difference_offsets']==[i],i)
    row.update(destinations=details,source_offset=0)
    c,h,p = f[P]
    parent = record(P,c,h)
    parent['unwind'] = q.frame(p,h,P)
    parent['paths'] = {}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for v in (SEQ,COPIED):
        o,s,_ = f[v]
        x, = [x for x in parent['relocations'] if x['symbol'].removeprefix('.text.')==s.name]
        t = bytes.fromhex(parent['target_hex'])
        check(dest(t,P,x['offset'])==v and t[x['offset']-1]==232,hex(v))
        b,r = extract(o,s)
        y, = [x for x in r if x['symbol'].removeprefix('.text.')==row['symbol']]
        t = read(v,tr.ends[v]-v)
        site, = [pc for pc,n,m,op in md.disasm_lite(t,v) if m=='call' and op==hex(A)]
        check(len(b)!=len(t) and b[y['offset']-1]==232 and b'duplicat' in t and b'cate key' in t,ty)
        parent['paths'][hex(v)] = dict(from_field=x['offset'],symbol=s.name,source_hex=b.hex(),
            target_hex=t.hex(),relocations=r,object_field=y['offset'],call=hex(site))
    return row,parent


def main():
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    q.frames = uw.load_target()
    print(own.SHA)
    docs = []
    for name in ('nonce-pairs','insert-210'):
        work = ROOT/('work/l1-'+name)
        dirs = [ROOT/(work/(key+'.path')).read_text().strip()/'release/deps' for key in ('first','second')]
        check(dirs[0]!=dirs[1],name)
        doc = run(dirs[0],name=='insert-210')
        check(doc==run(dirs[1],name=='insert-210'),name)
        docs.append(doc)
    (r,parent),control = docs
    print(hex(A),hex(tr.ends[A]),len(control['source_hex'])//2,tr.ends[A]-A,r['raw_equal_bytes'],
          r['non_relocation_bytes'],len(r['relocations']),len(r['unwind']['sites']))
    for v,p in parent['paths'].items():
        print(hex(P),v,p['call'],hex(A),len(p['source_hex'])//2,len(p['target_hex'])//2)
    save('bodies.bin',bytes.fromhex(r['source_hex']))
    doc = dict(sha256=own.SHA,records=[r],control=control,parent=parent)
    save('census.json',(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode())


if __name__=='__main__':
    main()
