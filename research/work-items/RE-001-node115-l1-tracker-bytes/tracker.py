"""RE-001 #3929. Bind the copied-byte SubAccountTracker twins and their drops."""
import json
import sys
from pathlib import Path
from collections import Counter

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-vault-json'))
from readers import (ROOT, own, sha, check, symbols, ELFFile, extract, compare, dest,
                     data, refs, section, resolve, imported, GOT, uw)

WORK = ROOT/'work/l1-tracker-bytes'
LEFT, RIGHT = 0x1811450, 0x47e8c70
CALLS = {
    LEFT: (0x17fbb40,0x2b64570,0x2b64960,0x18841b0,0x187e7e0),
    RIGHT: (0x47d2d20,0x4ee4590,0x4ee4860,0x4858bb0,0x48534e0),
}
PATTERNS = ('invalid_length','10SubAccount','6SeqMap','6Bucket','6SeqMap')
LITERAL = b'struct SubAccountTracker with 2 elements'


def save(file,raw):
    if sys.argv[1:]==['--write']:
        (HERE/file).write_bytes(raw)
    check((HERE/file).read_bytes()==raw,file)
    print(file,sha(raw))


def read(a,n):
    i = im.offset(a)
    return im.data[i:i+n]


def find(folder):
    defs,visitors,callers = {},[],[]
    for path in sorted(folder.glob('seqmap_json_visitors-*.rcgu.o')):
        with path.open('rb') as stream:
            magic = stream.read(4)
        if magic!=b'\x7fELF':
            continue
        o = ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            if not s.name or not s['st_size']:
                continue
            entry = o,s,path
            if s['st_info']['bind']!='STB_LOCAL':
                defs.setdefault(s.name,[]).append(entry)
            if '17SubAccountTracker' in s.name and '9___Visitor' in s.name:
                if '9visit_seq' in s.name and '15SeqDeserializer' in s.name and '6Copied' in s.name:
                    visitors.append(entry)
                if '9any_inner' in s.name:
                    callers.append(entry)
    (visitor,), (caller,) = visitors, callers
    return visitor,caller,defs


def datum(o,y,v,defs):
    u,z = resolve(o,y,defs)
    raw = data(u,z)
    buf = read(v,len(raw))
    (r,k), = refs(u,section(u,z))
    i = r['r_offset']
    check(im.within(v,'.data.rel.ro') and r['r_info_type']==1 and not r['r_addend'],hex(v))
    ptr = im.relative[v+i]
    out = dict(slot=hex(v+i),pointer=hex(ptr),source=raw.hex(),target=buf.hex())
    if i==24:
        check(raw==buf and len(raw)==32 and ptr==0x5c4f180 and ptr in ends and '8Expected3fmt' in k.name,k.name)
        out['method'] = k.name
        return out
    check(i==0,hex(v))
    src = data(*resolve(u,k,defs))[:int.from_bytes(raw[8:16],'little')]
    linked = read(ptr,int.from_bytes(buf[8:16],'little'))
    if len(raw)==16:
        check(raw==buf and src==linked==LITERAL,hex(v))
        out['context'] = linked.decode()
    else:
        crate = b'serde_core' if b'serde_core' in src else b'hashbrown'
        check(len(raw)==24 and raw[16:]==buf[16:] and crate in src and crate in linked and
              src.split(b'/src/')[-1]==linked.split(b'/src/')[-1],hex(v))
        out.update(file=linked.split(b'/src/')[-1].decode(),line=int.from_bytes(raw[16:20],'little'),
                   column=int.from_bytes(raw[20:],'little'),target_path_sha256=sha(linked))
    return out


def record(a,o,s):
    b,rel = extract(o,s)
    t = read(a,ends[a]-a)
    check(len(b)==len(t),(hex(a),len(b),len(t)))
    stats = compare(b,t,rel)
    check(stats['relocation_qualified'],hex(a))
    return dict(start=a,end=ends[a],symbol=s.name,source_hex=b.hex(),target_hex=t.hex(),
                source_body_sha256=sha(b),target_body_sha256=sha(t),relocations=rel,**stats)


def run(folder):
    (o,s,path),(c,h,_),defs = find(folder)
    caller = record(0x18c1e80,c,h)
    field, = [x for x in caller['relocations'] if x['symbol']=='.text.'+s.name]
    check(field['offset']==3543 and dest(bytes.fromhex(caller['target_hex']),caller['start'],3543)==LEFT,'caller')
    records,helpers = [],{}
    b,rel = extract(o,s)
    have = uw.Object(path.read_bytes()).frame(s['st_shndx'],0)
    check(len(b)==903 and len(rel)==23 and b[65:68]==b'\x31\xf6\xe8' and
          b[391:397]==bytes.fromhex('be01000000e8'),'extent and lengths')
    for a in CALLS:
        row = record(a,o,s)
        t = bytes.fromhex(row['target_hex'])
        want = frames.frame(a)
        check(not uw.differences(have,want) and have['sites']==want['sites'],'unwind')
        frame = {k:v.hex() if isinstance(v,bytes) else v for k,v in want.items()}
        bindings,details,sites = {},{},{}
        for x,(_,y) in zip(rel,refs(o,section(o,s)),strict=True):
            k,i,kind = x['symbol'],x['offset'],x['type']
            v = dest(t,a,i)
            check(x['addend']==-4 and b[i:i+4]==bytes(4) and bindings.setdefault(k,v)==v,k)
            bad = bytearray(t)
            bad[i] ^= 1
            check(dest(bad,a,i)!=v and compare(b,bad,rel)['relocation_qualified'],i)
            sites.setdefault(hex(v),[]).append(i)
            if hex(v) in details:
                continue
            if kind==2:
                d = datum(o,y,v,defs)
            elif kind==9:
                label,fn = GOT[v]
                check(label in k and im.relative[v]==fn and fn in ends,k)
                d = dict(function=hex(fn),end=hex(ends[fn]))
            elif kind==4 and k=='_Unwind_Resume':
                check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,k)
                imported(0x64ee178,7,k)
                d = dict(plt=k)
            else:
                check(kind==4 and PATTERNS[CALLS[a].index(v)] in k,k)
                u,z = resolve(o,y,defs)
                if z['st_info']['type']=='STT_SECTION':
                    z, = [e for e in symbols(u).iter_symbols() if e['st_shndx']==z['st_shndx']
                          and e['st_info']['type']=='STT_FUNC' and e['st_size']]
                helpers[hex(v)] = record(v,u,z)
                d = dict(function=hex(v),end=hex(ends[v]))
            details[hex(v)] = d
        check(set(CALLS[a])<=set(bindings.values()) and len(details)==len(bindings),'bindings')
        check([sites[hex(v)] for v in CALLS[a]]==[[68,397],[121],[296],[864],[885]],'call sites')
        for i in (0,392,554,898):
            bad = bytearray(t)
            bad[i] ^= 1
            check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
        row.update(source_offset=0,sites=sites,destinations=details,unwind=frame)
        records.append(row)
    check(len(helpers)==10,'helpers')
    return dict(sha256=own.SHA,records=records,caller=caller,helpers=helpers)


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA,'node')
    ends = {r['start']:r['end'] for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    check((ends[LEFT],ends[RIGHT])==(0x18117d7,0x47e8ff7),'twins')
    frames = uw.load_target()
    first,second = [ROOT/(WORK/(run+'.path')).read_text().strip() for run in ('first','second')]
    doc = run(first/'release/deps')
    check(first!=second and doc==run(second/'release/deps'),'clean rebuild')
    print(own.SHA)
    for a,(_,x,y,_,_) in CALLS.items():
        first_map,second_map = [doc['helpers'][hex(v)] for v in (x,y)]
        check(first_map['source_hex']==second_map['source_hex'] and
              '10SubAccount' not in second_map['symbol'],'map control')
        fields = doc['records'][int(a==RIGHT)]['relocations']
        t = bytearray(read(a,903))
        for i,v in [(121,y),(296,x)]:
            t[i:i+4] = (v-a-i-4).to_bytes(4,'little',signed=True)
        check(compare(bytes.fromhex(doc['records'][0]['source_hex']),t,fields)['relocation_qualified']
              and [dest(t,a,i) for i in (121,296)]!=[x,y],'swapped calls')
        print(hex(a),'swapped calls pass mask, fail binding',hex(x),hex(y))
    for row in doc['records']+[doc['caller']]+list(doc['helpers'].values()):
        print(hex(row['start']),hex(row['end']),row['bytes'],row['raw_equal_bytes'],
              row['equal_non_relocation_bytes'],Counter(x['type'] for x in row['relocations']),
              len(row['unwind']['sites']) if 'unwind' in row else '-')
    save('comparison.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode())
    save('bodies.bin',bytes.fromhex(doc['records'][0]['source_hex']))
