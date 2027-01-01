"""RE-001 #3929. SubAccount writer specializations and shared calls in node 115."""
import json
from pathlib import Path
import sys
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-envelope'))
from verify import ROOT, own, sha, check, symbols, ELFFile, extract, compare, dest
from pair.verify import data, section, refs
import unwind_compare_115 as uw
import inventory as inv

WORK = ROOT/'work/l1-subaccount-writers'
VEC, FALL = 0x274bfc0, 0x274c270
VH, FH = 0x226e3e0, 0x2277b70
RES, MAP, ARRAY = 0x231e050, 0x25e7670, 0x25e7940
STR, FSTR, HEX = 0x25e8bf0, 0x25e8750, 0x64e4d08
ADDR = 0x5ed201
LITERAL = {ADDR:b'Address', 0x5f66ce:b'n', 0x5f687a:b's', 0x5f6d13:b'm'}
ROLE = {VEC:'10SubAccountNt', FALL:'10SubAccountNt', VH:'serialize_newtype_struct',
        FH:'serialize_newtype_struct', MAP:'write_map_len', ARRAY:'write_array_len',
        STR:'write_str', FSTR:'write_str', HEX:'to_hex_raw', RES:'do_reserve_and_handle',
        0x64df498:'handle_error', 0x231dc90:'finish_grow', 0x25eab50:'to_u8'}
LEN_CALLS = [0x25eab50]+[0x231dc90]*3+[RES]*3
EXPECTED = {
    VEC:[STR,ADDR,VH,ADDR,VH]+[RES]*7,
    FALL:[MAP,ARRAY,0x5f66ce,FSTR,FSTR,0x5f687a,FSTR,ADDR,FH,0x5f6d13,FSTR,ADDR,FH],
    VH:[HEX,STR,HEX,0x5f3c3c], FH:[HEX,FSTR,HEX,0x5f3c3c],
    RES:[0x64df498,0x231dc90,0x64df498], MAP:LEN_CALLS, ARRAY:LEN_CALLS,
}


def save(name, raw):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(raw)
    check((HERE/name).read_bytes()==raw, name)
    print(name,sha(raw))


def select(folder):
    objects = {}
    for path in sorted(folder.glob('probe*.o')):
        o = ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            if s['st_info']['type']=='STT_FUNC' and s['st_size'] and s.name:
                check(s.name not in objects,s.name)
                objects[s.name] = o,s,path
    roots = {}
    for a in [VEC,FALL]:
        key, = [k for k in objects if ROLE[a] in k and '9Serialize9serialize' in k
                and '10Serializer' in k and '15StructMapConfig' not in k and ('14FallibleWriter' in k)==(a==FALL)]
        roots[a] = key
    return objects,roots


def run(path,im,ends,frames):
    def read(v,n):
        off = im.offset(v)
        return im.data[off:off+n]

    objs,binding = select(path/'normal')
    records, bodies = [],b''
    for a,targets in EXPECTED.items():
        o,s,f = objs[binding[a]]
        b,r = extract(o,s)
        check(len(b)==ends[a]-a and s['st_value']==0 and len(b)==section(o,s).data_size,hex(a))
        t = read(a,len(b))
        stats = compare(b,t,r)
        check(stats['relocation_qualified'],hex(a))
        frame = frames.frame(a)
        diff = uw.differences(uw.Object(f.read_bytes()).frame(s['st_shndx'],0),frame)
        check(not diff,(hex(a),diff))
        unwind = {k:v.hex() if isinstance(v,bytes) else v for k,v in frame.items()}
        links = []
        for x,(_,sym),v in zip(r,refs(o,section(o,s)),targets,strict=True):
            i,k = x['offset'],x['symbol']
            check(x['addend']==-4 and x['width']==4 and b[i:i+4]==bytes(4)
                  and dest(t,a,i)==v,(hex(a),i))
            link = dict(offset=i,destination=hex(v))
            if x['type']==2:
                raw = data(o,sym)
                check(raw and raw==read(v,len(raw)) and im.within(v,'.rodata'),hex(v))
                if v in LITERAL:
                    check(raw==LITERAL[v],hex(v))
                link['literal_hex'] = raw.hex()
            else:
                fn = im.relative[v] if x['type']==9 else v
                check(x['type'] in (4,9) and ROLE[v] in k and fn in ends and
                      binding.setdefault(v,k)==k,(hex(v),k))
                if x['type']==9:
                    check(fn=={HEX:0x2eabb50,0x64df498:0x141e264}[v],hex(v))
                link.update(function=hex(fn),end=hex(ends[fn]))
            bad = bytearray(t)
            bad[i] ^= 1
            check(compare(b,bad,r)['relocation_qualified'] and dest(bad,a,i)!=v,i)
            links.append(link)
        for i in [0,len(t)//2,len(t)-1]:
            if any(x['offset']<=i<x['offset']+4 for x in r):
                continue
            bad = bytearray(t)
            bad[i] ^= 1
            check(compare(b,bad,r)['non_relocation_difference_offsets']==[i],i)
        records.append(dict(start=a,end=ends[a],symbol=s.name,source_hex=b.hex(),target_hex=t.hex(),
                            source_body_sha256=sha(b),target_body_sha256=sha(t),source_offset=len(bodies),
                            relocations=r,bindings=links,unwind=unwind,**stats))
        bodies += b
    check(len(set(binding.values()))==len(binding),'collapsed bindings')
    gaps = {}
    for a in (STR,FSTR):
        o,s,_ = objs[binding[a]]
        b,r = extract(o,s)
        check(len(b)!=ends[a]-a,hex(a))
        gaps[hex(a)] = dict(symbol=s.name,source=len(b),target=ends[a]-a,source_hex=b.hex(),
                            target_hex=read(a,ends[a]-a).hex(),relocations=r)
    controls = {}
    for mode in ('stock','other'):
        objs,roots = select(path/mode)
        for a in roots:
            o,s,_ = objs[roots[a]]
            b,r = extract(o,s)
            d = dict(symbol=s.name,source_hex=b.hex(),length=len(b),relocations=r)
            if mode=='stock':
                check(len(b)=={VEC:726,FALL:412}[a],len(b))
            else:
                d.update(compare(b,read(a,ends[a]-a),r))
                if a==VEC:
                    check(d['non_relocation_difference_offsets']==[301],'immediate')
                else:
                    check(d['relocation_qualified'],'mask')
                    _,sym = refs(o,section(o,s))[9]
                    check(r[9]['offset']==261 and data(o,sym)==b'z' and read(0x5f6d13,1)==b'm','literal')
                    d['wrong_key'] = 'z'
            controls[f'{mode}-{a:x}'] = d
    return dict(sha256=own.SHA,records=records,controls=controls,gaps=gaps),bodies


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA,'node')
    ends = {r['start']:r['end'] for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    frames = uw.load_target()
    first,second = [run(ROOT/(WORK/(n+'.path')).read_text().strip(),im,ends,frames) for n in ('first','second')]
    check(first==second,'repeat')
    doc,bodies = first
    print(own.SHA)
    for r in doc['records']:
        print(hex(r['start']),hex(r['end']),r['bytes'],r['raw_equal_bytes'],r['equal_non_relocation_bytes'],
              len(r['relocations']),len(r['unwind']['sites'] or []))
    for a,g in doc['gaps'].items():
        print(a,g['source'],g['target'],'different extent')
    save('comparison.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode())
    save('bodies.bin',bodies)
