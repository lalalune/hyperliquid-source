"""Match user insertions using their specific tuple readers and both SeqMap accessors."""
import csv
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-insert-questions'))
import compare as q
from compare import (tr, own, check, sha, uw, refs, section, record, read, dest, helper,
                     compare, extract, imported, capstone, symbols)

# Insertion -> payload marker, parent, pair visitor, copied visitor, tuple reader,
# grow_one slot + target, reserve_rehash target, optional destructor.
CASES = {
    0x4ee9060: ('8BTreeSet',0x4adde80,0x4ed9ac0,0x4ed80f0,0x4bc9c30,
                0x64e63c8,0x43bbe90,0x3ee2470,0x5246b60),
    0x4eec740: ('13SpotUserState',0x4b71e30,0x4ede1e0,0x4edb240,0x4a54140,
                0x64e6338,0x43bc360,0x3ee1cc0,0x4e51660),
    0x4eed930: ('6String',0x4c173d0,0x4ee3030,0x4edf3a0,0x4a0f5d0,
                0x64e6238,0x43bbe90,0x3ee4af0,None),
}
HASH = 0x4ef4560
FEE = 0x4ef16f0


def save(name,buf):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(buf)
    check((HERE/name).read_bytes()==buf,name)
    print(name,sha(buf))


def find(folder):
    out = {}
    for path in sorted(folder.glob('seqmap_json_visitors-*.alt_state_decode-*.rcgu.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':
            continue
        o = tr.ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            n = s.name
            if not s['st_size'] or s['st_info']['type']!='STT_FUNC':
                continue
            if '11insert_full' in n and '10NonceSetDe' in n:
                out['tree'] = o,s,path
            if '4User' not in n:
                continue
            if '11insert_full' in n and '12FeeUserState' in n:
                out[FEE] = o,s,path
            for a,(tag,root,seq,copied,pair,*_) in CASES.items():
                if tag not in n or n.index('4User')>n.index(tag) or (tag=='8BTreeSet' and '5Token' not in n):
                    continue
                if '11insert_full' in n and '8indexmap3map' in n:
                    v = a
                elif '9any_inner' in n and '13ReadRefReader' in n and '12TupleVisitor' in n:
                    v = pair
                elif '6SeqMapppp' in n and '9any_inner' in n and '13ReadRefReader' in n:
                    v = root
                elif '6SeqMapppp' in n and '9visit_seq' in n:
                    v = copied if '6Copied' in n else seq
                else:
                    continue
                check(v not in out,(hex(v),n))
                out[v] = o,s,path
    return out


def insertion(a,entry,defs):
    tag,_,_,_,_,slot,grow,rehash,drop = CASES[a]
    o,s,p = entry
    row = record(a,o,s)
    row['unwind'] = q.frame(p,s,a)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    slots = q.GOT | {slot:('grow_one',grow),slot+8:('reserve_rehash',rehash)}
    direct = {HASH:'6digest',0x5963980:'try_reserve_exact',0x5963800:'13reserve_exact'}
    if drop:
        direct[drop] = '4drop' if a==0x4ee9060 else tag
    else:
        del slots[0x64df4c0]
        slots[0x64df4a0] = ('_rjem_sdallocx',0x635de30)
    seen,details = {},{}
    for x,(_,y) in zip(row['relocations'],refs(o,section(o,s)),strict=True):
        i,k,n = x['offset'],x['type'],x['symbol']
        v = dest(t,a,i)
        check(x['addend']==-4 and b[i:i+4]==bytes(4) and seen.setdefault(n,v)==v,i)
        if k==2:
            d = q.location(o,y,v,defs,False)
            # The temporary copy has a fresh path on every build.
            d.pop('source_sha256')
            d['source_line_column'] = d.pop('source')[32:]
        elif k==9:
            label,fn = slots[v]
            check(tr.im.relative[v]==fn and label in n and (v<slot or tag in n),n)
            d = dict(function=hex(fn),end=hex(tr.ends[fn]))
        elif k==4 and n=='_Unwind_Resume':
            check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,n)
            imported(0x64ee178,7,n)
            d = dict(plt=n)
        else:
            check(k==4 and direct[v] in n and b[i-1]==232,n)
            u,z = helper(o,y,defs)
            if v==drop:
                src,r = extract(u,z)
                tgt = read(v,tr.ends[v]-v)
                check((len(src),len(tgt))=={0x5246b60:(730,849),0x4e51660:(154,276)}[v],'drop')
                d = dict(status='extent mismatch',source_hex=src.hex(),target_hex=tgt.hex(),relocations=r)
            else:
                d = record(v,u,z)
            if v==HASH:
                (r,m), = refs(u,section(u,z))
                check(dest(read(v,tr.ends[v]-v),v,r['r_offset'])==q.HASH,'writer')
                d['writer'] = q.direct(*helper(u,m,defs),q.HASH)
        entry = details.setdefault(hex(v),dict(binding=d,fields=[]))
        check(d==entry['binding'],v)
        entry['fields'].append(i)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,row['relocations'])['relocation_qualified'],i)
    check(q.LOC|set(slots)|set(direct)|{0x63f0a50}==set(seen.values()),'bindings')
    for i in (0,17,len(t)//2,len(t)-5):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,row['relocations'])['non_relocation_difference_offsets']==[i],i)
    row['destinations'] = details
    return row


def run(folder):
    f = find(folder)
    defs = tr.find(folder)[2]
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    with (ROOT/'research/work-items/RE-001-node115-l1-oid-pairs/families.tsv').open() as fp:
        families = {int(r['visitor'],16):r for r in csv.DictReader(fp,delimiter='\t')}
    rows,parents = [],{}
    for a,(tag,root,seq,copied,pair,*_) in CASES.items():
        row = insertion(a,f[a],defs)
        rows.append(row)
        c,h,p = f[root]
        parent = record(root,c,h)
        parent['unwind'] = q.frame(p,h,root)
        parent['paths'] = {}
        for v in (seq,copied):
            o,s,_ = f[v]
            x, = [x for x in parent['relocations'] if x['symbol'].removeprefix('.text.')==s.name]
            t = bytes.fromhex(parent['target_hex'])
            check(dest(t,root,x['offset'])==v and t[x['offset']-1]==232,hex(v))
            b,r = extract(o,s)
            t = read(v,tr.ends[v]-v)
            calls = {int(op,16):pc for pc,n,m,op in md.disasm_lite(t,v) if m=='call' and op.startswith('0x')}
            edge = families[v]
            for key,value in [('root',root),('root_end',tr.ends[root]),('parent_call',root+x['offset']-1),
                              ('visitor_end',tr.ends[v]),('capacity_call',calls[0x4efeeb0]),
                              ('shared_call',calls[a]),('shared_destination',a),('destination_end',tr.ends[a])]:
                check(hex(value)==edge[key],key)
            check(len(b)!=len(t) and b'duplicat' in t and b'cate key' in t,hex(v))
            y, = [x for x in r if x['symbol'].removeprefix('.text.')==row['symbol']]
            check(b[y['offset']-1]==232,tag)
            parent['paths'][hex(v)] = dict(from_field=x['offset'],symbol=s.name,source_hex=b.hex(),
                target_hex=t.hex(),relocations=r,object_field=y['offset'],call=hex(calls[a]))
            if v==seq:
                u,z,path = f[pair]
                parent['tuple'] = record(pair,u,z)
                parent['tuple']['call'] = hex(calls[pair])
                parent['tuple']['unwind'] = q.frame(path,z,pair)
                field, = [x for x in r if x['symbol'].removeprefix('.text.')==z.name]
                check(b[field['offset']-1]==232 and field['offset']<y['offset'] and calls[pair]<calls[a],tag)
        parents[hex(root)] = parent
    other = record(0x4ee9060,*f['tree'][:2])
    check(other['source_hex']==rows[0]['source_hex'] and other['symbol']!=rows[0]['symbol'],'alias')
    o,s,_ = f[FEE]
    b,r = extract(o,s)
    t = read(FEE,tr.ends[FEE]-FEE)
    diff = compare(b,t,r)['non_relocation_difference_offsets']
    check(len(diff)==52 and diff[:2]==[13,14],'fee')
    fee = dict(symbol=s.name,source_hex=b.hex(),target_hex=t.hex(),fields=r,differences=diff)
    return dict(records=rows,parents=parents,alternative=other,fee=fee,sha256=own.SHA)


def stable(doc):
    # Crate disambiguators and anonymous data symbols depend on temporary paths.
    def normalize(obj):
        if isinstance(obj,list):
            for item in obj:
                normalize(item)
        elif isinstance(obj,dict):
            for key,item in obj.items():
                if key=='symbol':
                    obj[key] = re.sub(r'Cs[a-zA-Z0-9]+_', 'Cs_',re.sub(r'anon\.[0-9a-f]{32}|\.llvm\.[0-9]+',lambda m: 'anon' if m[0].startswith('anon') else '.llvm',item))
                else:
                    normalize(item)
    normalize(doc)
    return doc


def main():
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    q.frames = uw.load_target()
    work = ROOT/'work/l1-user-inserts'
    dirs = [ROOT/(work/(key+'.path')).read_text().strip()/'release/deps' for key in ('first','second')]
    check(dirs[0]!=dirs[1],'rebuild')
    doc = stable(run(dirs[0]))
    check(doc==stable(run(dirs[1])),'second build')
    print(own.SHA)
    bodies = bytearray()
    for r in doc['records']:
        a = r['start']
        r['source_offset'] = len(bodies)
        bodies.extend(bytes.fromhex(r['source_hex']))
        print(hex(a),hex(r['end']),r['end']-a,r['raw_equal_bytes'],r['non_relocation_bytes'],
              len(r['relocations']),len(r['unwind']['sites']))
        root = CASES[a][1]
        for v,p in doc['parents'][hex(root)]['paths'].items():
            print(hex(root),v,p['call'],hex(a),len(p['source_hex'])//2,len(p['target_hex'])//2)
    print(hex(FEE),'different',len(doc['fee']['differences']))
    save('bodies.bin',bodies)
    save('census.json',(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode())


if __name__=='__main__':
    main()
