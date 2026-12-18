"""RE-001 #3929. Compare the two Oid insertion paths including the rotation control."""
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-insert-questions'))
import compare as q
from compare import (own, tr, uw, sha, check, read, symbols, record, extract,
                     compare, dest, refs, section, helper, capstone)

CASES = {
    0x4eeed90: ('BookOrderKey', 0x4923c60, 0x4edd1e0, 0x4ed9090, 41, 0x64e6258, 0x43bbf00, 0x3ed9150),
    0x4ef3170: ('Cloid', 0x4c08c60, 0x4ee2150, 0x4edcf20, 40, 0x64e6208, 0x43bbe20, 0x3edd130),
}


def save(file,buf):
    if sys.argv[1:]==['--write']:
        (HERE/file).write_bytes(buf)
    check((HERE/file).read_bytes()==buf,file)
    print(file,sha(buf))


def find(folder,control):
    out = {}
    for p in sorted(folder.glob('seqmap_json_visitors-*.alt_state_decode-*.rcgu.o')):
        if p.read_bytes()[:4]!=b'\x7fELF':
            continue
        o = tr.ELFFile.load_from_path(str(p))
        for s in symbols(o).iter_symbols():
            name = s.name
            if not s['st_size'] or s['st_info']['type']!='STT_FUNC' or '3Oid' not in name:
                continue
            if ('13FxBuildHasher' if control else '7OrderId') not in name:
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
                check(v not in out,name)
                out[v] = o,s,p
    return out


def insertion(entry,a,defs):
    ty,_,_,_,at,gslot,grow,rehash = CASES[a]
    o,s,p = entry
    row = record(a,o,s)
    row['unwind'] = q.frame(p,s,a)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    check(b[at]==t[at]==20 and not row['unwind']['lsda_va'],ty)
    slots = {k:v for k,v in q.GOT.items() if k!=0x64df4c0}
    slots.update({gslot:('grow_one',grow),gslot+8:('reserve_rehash',rehash)})
    direct = {0x5963980:'try_reserve_exact',0x5963800:'13reserve_exact'}
    seen,details = {},{}
    for x,(_,y) in zip(row['relocations'],refs(o,section(o,s)),strict=True):
        i,k,name = x['offset'],x['type'],x['symbol']
        v = dest(t,a,i)
        check(x['addend']==-4 and b[i:i+4]==bytes(4) and seen.setdefault(name,v)==v,i)
        if k==2:
            d = q.location(o,y,v,defs,False)
        elif k==9:
            label,fn = slots[v]
            check(tr.im.relative[v]==fn and label in name and (v<gslot or ty in name),name)
            d = dict(function=hex(fn),end=hex(tr.ends[fn]))
        else:
            check(k==4 and direct[v] in name and b[i-1]==232,name)
            d = record(v,*helper(o,y,defs))
        binding = details.setdefault(hex(v),dict(binding=d,fields=[]))
        check(d==binding['binding'],v)
        binding['fields'].append(i)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,row['relocations'])['relocation_qualified'],i)
    check(set(seen.values())==q.LOC|set(slots)|set(direct) and len(details)==len(seen),ty)
    for i in (0,at,len(t)//2,len(t)-5):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,row['relocations'])['non_relocation_difference_offsets']==[i],i)
    row['destinations'] = details
    return row


def run(folder,control):
    funcs = find(folder,control)
    defs = {} if control else tr.find(folder)[2]
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    rows,parents = [],{}
    for a,(ty,root,seq,copied,at,*_) in CASES.items():
        if control:
            o,s,p = funcs[a]
            b,r = extract(o,s)
            t = read(a,tr.ends[a]-a)
            check(len(b)==len(t) and b[at]==26 and
                  compare(b,t,r)['non_relocation_difference_offsets']==[at],ty)
            rows.append(dict(symbol=s.name,source_hex=b.hex(),relocations=r,offset=at))
            continue
        row = insertion(funcs[a],a,defs)
        rows.append(row)
        c,h,p = funcs[root]
        parent = record(root,c,h)
        parent['unwind'] = q.frame(p,h,root)
        parent['paths'] = {}
        for v in (seq,copied):
            o,s,_ = funcs[v]
            x, = [x for x in parent['relocations'] if x['symbol'].removeprefix('.text.')==s.name]
            t = bytes.fromhex(parent['target_hex'])
            check(dest(t,root,x['offset'])==v and t[x['offset']-1]==232,hex(v))
            b,r = extract(o,s)
            y, = [x for x in r if x['symbol'].removeprefix('.text.')==row['symbol']]
            t = read(v,tr.ends[v]-v)
            site, = [pc for pc,n,m,op in md.disasm_lite(t,v) if m=='call' and op==hex(a)]
            check(len(b)!=len(t) and b[y['offset']-1]==232 and b'duplicat' in t and b'cate key' in t,ty)
            parent['paths'][hex(v)] = dict(from_field=x['offset'],symbol=s.name,source_hex=b.hex(),
                target_hex=t.hex(),relocations=r,object_field=y['offset'],call=hex(site),insert=hex(a))
        parents[hex(root)] = parent
    return rows,parents


def main():
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    q.frames = uw.load_target()
    print(own.SHA)
    docs = []
    for name in ('oid-pairs','insert-210'):
        work = ROOT/('work/l1-'+name)
        dirs = [ROOT/(work/(key+'.path')).read_text().strip()/'release/deps' for key in ('first','second')]
        check(dirs[0]!=dirs[1],name)
        doc = run(dirs[0],name=='insert-210')
        check(doc==run(dirs[1],name=='insert-210'),name)
        docs.append(doc)
    (rows,parents),(controls,_) = docs
    bodies = bytearray()
    for r,c in zip(rows,controls,strict=True):
        b = bytes.fromhex(r['source_hex'])
        check([i for i,(x,y) in enumerate(zip(b,bytes.fromhex(c['source_hex']),strict=True)) if x!=y]==[c['offset']],'control')
        r['source_offset'] = len(bodies)
        bodies.extend(b)
        print(hex(r['start']),hex(r['end']),len(b),r['raw_equal_bytes'],r['non_relocation_bytes'],
              len(r['relocations']),c['offset'])
    for a,r in parents.items():
        for v,p in r['paths'].items():
            print(a,v,p['call'],p['insert'],len(p['source_hex'])//2,len(p['target_hex'])//2)
    save('bodies.bin',bodies)
    doc = dict(sha256=own.SHA,records=rows,control=controls,callers=parents)
    save('census.json',(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode())


if __name__=='__main__':
    main()
