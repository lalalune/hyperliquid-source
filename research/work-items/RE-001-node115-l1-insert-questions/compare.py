"""RE-001 #3929. Compare three insertions, the two incoming paths each and their cleanup."""
import sys
from pathlib import Path
import json
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-history-asset'))
from visitors import (tr, own, uw, check, sha, read, record, symbols, dest, refs, section,
                      resolve, data, compare, helper, imported, extract, ROOT)

# insert -> value type, any_inner, SeqAccess, copied-byte access, destructor,
# grow_one GOT and body, reserve_rehash GOT and body.
CASES = {
    0x4ee94e0: ('SettledQuestionSpec',0x4a45aa0,0x4ed7880,0x4ed9e80,0x4e52470,
                0x64e6388,0x43bbdb0,0x64e6390,0x3ede090),
    0x4eeccf0: ('PerpUserState',0x4a3bac0,0x4ed6540,0x4ed5920,0x4e515c0,
                0x64e6318,0x43bc440,0x64e6320,0x3edb5d0),
    0x4ef1b70: ('QuestionSpec',0x48c6360,0x4edfbb0,0x4ee1450,0x4e51ff0,
                0x64e6218,0x43bcbb0,0x64e6220,0x3edc980),
}
GOT = {0x64df620:('panic_bounds_check',0x1680cbf),0x64df520:('add_overflow',0x1681da0),
       0x64df848:('sub_overflow',0x1681e40),0x64df4c0:('panic_in_cleanup',0x1680cab)}
LOC = {0x649e948,0x649e990,0x649e978,0x649ed48,0x649ed78,0x649eb20,0x649eb08,
       0x649ed18,0x649ec40,0x649ed30,0x649e8e8}
HASH = 0x4ecead0


def save(file,buf):
    p = HERE/file
    if sys.argv[1:]==['--write']:
        p.write_bytes(buf)
    check(p.read_bytes()==buf,file)
    print(file,sha(buf))


def location(o,y,v,defs,old):
    u,z = resolve(o,y,defs)
    raw,linked = data(u,z),read(v,24)
    (r,m), = refs(u,section(u,z))
    check(len(raw)==24 and r['r_info_type']==1 and r['r_offset']==0 and r['r_addend'] in (0,101),v)
    ptr = tr.im.relative[v]
    src = data(*resolve(u,m,defs))[r['r_addend']:][:int.from_bytes(raw[8:16],'little')]
    tgt = read(ptr,int.from_bytes(linked[8:16],'little'))
    tail = b'/src/map/core.rs' if b'indexmap' in tgt else b'/src/raw/mod.rs'
    crate = b'indexmap' if b'indexmap' in tgt else b'hashbrown-0.15.2'
    line = int.from_bytes(raw[16:20],'little')
    expected = int.from_bytes(linked[16:20],'little')
    shift = 3 if old and v in (0x649e990,0x649e978) else 0
    check(all(crate in path and path.endswith(tail) for path in (src,tgt))
          and raw[20:]==linked[20:] and line==expected+shift,hex(v))
    return dict(source=raw.hex(),target=linked.hex(),line=line,target_line=expected,
                addend=r['r_addend'],path=tail.decode(),source_sha256=sha(src),target_sha256=sha(tgt),pointer=hex(ptr))


def frame(path,s,a):
    obj = uw.Object(path.read_bytes()).frame(s['st_shndx'],0)
    want = frames.frame(a)
    check(not uw.differences(obj,want) and obj['sites']==want['sites'],hex(a))
    return {k:v.hex() if isinstance(v,bytes) else v for k,v in want.items()}


def direct(u,z,v):
    if v!=HASH:
        return record(v,u,z)
    b = data(u,z)
    t = read(v,tr.ends[v]-v)
    check(len(b)==len(t)==471 and not u.get_section_by_name('.rela'+section(u,z).name)
          and [i for i in range(len(t)) if b[i]!=t[i]]==[35],'hasher')
    return dict(symbol=z.name,source_hex=b.hex(),target_hex=t.hex(),difference=35)


def insertion(entry,a,defs,old):
    ty,_,_,_,drop,gslot,grow,rslot,rehash = CASES[a]
    o,s,path = entry
    row = record(a,o,s)
    row['unwind'] = frame(path,s,a)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    slots = GOT | {gslot:('grow_one',grow),rslot:('reserve_rehash',rehash)}
    calls = {HASH:'Hasher5write',0x5963980:'try_reserve_exact',0x5963800:'13reserve_exact',drop:ty}
    details,seen = {},{}
    for x,(_,y) in zip(row['relocations'],refs(o,section(o,s)),strict=True):
        i,k,name = x['offset'],x['type'],x['symbol']
        v = dest(t,a,i)
        check(x['addend']==-4 and b[i:i+4]==bytes(4) and seen.setdefault(name,v)==v,i)
        if k==2 and v in LOC:
            d = location(o,y,v,defs,old)
        elif k==2:
            c = data(*resolve(o,y,defs))[:16]
            check(v in (0x4522f0,0x4511c0) and c==read(v,16) and '.LCPI' in name,v)
            d = dict(constant=c.hex())
        elif k==9 and v==0x64df508:
            check(name=='memcpy' and ty=='PerpUserState',name)
            imported(v,6,name)
            d = dict(external=name)
        elif k==9:
            pattern,fn = slots[v]
            check(tr.im.relative[v]==fn and fn in tr.ends and pattern in name,name)
            if v in (gslot,rslot):
                check(ty in name,ty)
            d = dict(function=hex(fn),end=hex(tr.ends[fn]))
        elif k==4 and name=='_Unwind_Resume':
            check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,name)
            imported(0x64ee178,7,name)
            d = dict(plt=name)
        else:
            check(k==4 and calls[v] in name and b[i-1]==232,name)
            d = direct(*helper(o,y,defs),v)
        detail = details.setdefault(hex(v),dict(binding=d,fields=[]))
        check(d==detail['binding'],v)
        detail['fields'].append(i)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,row['relocations'])['relocation_qualified'],i)
    check(LOC | set(slots) | set(calls) <= set(seen.values()) and
          len(details[hex(drop)]['fields'])==3 and len(details)==len(seen),ty)
    for i in (0,17,len(t)//2,len(t)-5):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,row['relocations'])['non_relocation_difference_offsets']==[i],i)
    row['destinations'] = details
    return row


def functions(folder):
    targets = {}
    for p in folder.glob('seqmap_json_visitors-*.alt_state_decode-*.rcgu.o'):
        if p.read_bytes()[:4]!=b'\x7fELF':
            continue
        o = tr.ELFFile.load_from_path(str(p))
        for s in symbols(o).iter_symbols():
            name = s.name
            if not s['st_size'] or s['st_info']['type']!='STT_FUNC':
                continue
            for a,(ty,root,seq,copied,*_) in CASES.items():
                if str(len(ty))+ty not in name:
                    continue
                if '11insert_full' in name and '8indexmap3map' in name:
                    v = a
                elif '6SeqMapppp' in name and '9any_inner' in name and '13ReadRefReader' in name:
                    v = root
                elif '6SeqMapppp' in name and '9visit_seq' in name:
                    v = copied if '6Copied' in name else seq
                else:
                    continue
                check(v not in targets,name)
                targets[v] = o,s,p
    return targets


def run(folder,old):
    defs = tr.find(folder)[2]
    funcs = functions(folder)
    rows,paths = [],{}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for a,(ty,root,seq,copied,*_) in CASES.items():
        row = insertion(funcs[a],a,defs,old)
        rows.append(row)
        if old:
            continue
        c,h,p = funcs[root]
        parent = record(root,c,h)
        parent['unwind'] = frame(p,h,root)
        parent['paths'] = {}
        for v in (seq,copied):
            o,s,_ = funcs[v]
            x, = [x for x in parent['relocations'] if x['symbol'].removeprefix('.text.')==s.name]
            t = bytes.fromhex(parent['target_hex'])
            check(dest(t,root,x['offset'])==v and t[x['offset']-1]==232,(ty,hex(v)))
            b,r = extract(o,s)
            y, = [x for x in r if x['symbol'].removeprefix('.text.')==row['symbol']]
            t = read(v,tr.ends[v]-v)
            site, = [pc for pc,n,m,op in md.disasm_lite(t,v) if m=='call' and op==hex(a)]
            check(len(b)!=len(t) and b[y['offset']-1]==232 and b'duplicat' in t and b'cate key' in t,ty)
            parent['paths'][hex(v)] = dict(from_field=x['offset'],symbol=s.name,source_hex=b.hex(),
                target_hex=t.hex(),relocations=r,object_field=y['offset'],call=hex(site),insert=hex(a))
        paths[hex(root)] = parent
    return rows,paths


def main():
    global frames
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    frames = uw.load_target()
    print(own.SHA)
    docs = []
    for name in ('210','questions'):
        work = ROOT/('work/l1-insert-'+name)
        dirs = [ROOT/(work/(key+'.path')).read_text(encoding="utf-8").strip()/'release/deps' for key in ('first','second')]
        check(dirs[0]!=dirs[1],name)
        doc = run(dirs[0],name=='questions')
        check(doc==run(dirs[1],name=='questions'),name)
        docs.append(doc)
    (rows,paths),(control,_) = docs
    bodies = bytearray()
    for r,c in zip(rows,control,strict=True):
        check(r['source_hex']==c['source_hex'] and r['symbol']!=c['symbol'],'version control')
        r['source_offset'] = len(bodies)
        bodies.extend(bytes.fromhex(r['source_hex']))
        print(hex(r['start']),hex(r['end']),r['raw_equal_bytes'],r['non_relocation_bytes'],
              len(r['relocations']),len(r['unwind']['sites']))
    for a,r in paths.items():
        for v,p in r['paths'].items():
            print(a,v,p['call'],p['insert'],len(p['source_hex'])//2,len(p['target_hex'])//2)
    save('bodies.bin',bodies)
    doc = dict(sha256=own.SHA,records=rows,version_control=control,callers=paths)
    save('census.json',(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode())


if __name__=='__main__':
    main()
