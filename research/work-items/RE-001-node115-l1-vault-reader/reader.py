"""RE-001 #3929. Follow the three RMP visitor calls from a single compiled caller."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-envelope'))
from verify import ROOT, own, sha, check, symbols, ELFFile, cfi, extract, compare, dest
from pair.verify import data, name, refs, section

WORK = ROOT/'work/l1-vault-reader'
START, CALLER = 0x4d62e90, 0x4add620
MAP, STREAM = 0x4d623a0, 0x4d63120
LENGTH, UNIT = 0x47d2d20, 0x579d860
METHODS = {
    0x649ad18: (0x4d9c2d0, b'adjacently tagged enum VaultRelationship'),
    0x649a7d8: (0x4d9c170, b'struct variant VaultRelationship::Parent'),
    0x649ba18: (0x5c4f180, None),
    0x64af240: (0x57a7010, None),
}
GOT = {0x64dfed0:(0x5c4f380,'Unexpected'), 0x64df520:(0x1681da0,'panic_const_add_overflow'),
       0x64df6c8:(0x1689420,'Display3fmt')}
CALLS = {LENGTH:'invalid_length', UNIT:'visit_u8', 0x4892290:'6custom', 0x57a6f70:'8Expected'}
EXPECTED = {
    START: [0x649ad18,LENGTH,0x649ad18,LENGTH,0x916128,0x916187,UNIT,0x916128,
            0x916181,UNIT,0x649a7d8,0x64dfed0,0x57a6f70,0x44f07a,0x4892290,
            0x649bab8,0x649ba18,0x64dfed0,0x57a6f70,0x446a6b,0x4892290,0x649cef8,0x64df520],
    LENGTH: [0x64df6c8,0x57a6f70,0x44a7ff,0x4892290],
    UNIT: [0x64af240,0x64dfed0,0x57a6f70,0x44f07a,0x4892290],
}


def save(file, raw):
    if sys.argv[1:]==['--write']:
        (HERE/file).write_bytes(raw)
    check((HERE/file).read_bytes()==raw,file)
    print(file,sha(raw))


def objects(root):
    defs = {}
    for path in sorted(root.glob('*.o')):
        obj = ELFFile.load_from_path(str(path))
        for sym in symbols(obj).iter_symbols():
            if sym.name and isinstance(sym['st_shndx'],int):
                defs[sym.name] = obj,sym
    return defs


def visitor(defs, *parts):
    key, = [k for k in defs if '17VaultRelationship' in k and '9___Visitor' in k
            and '6___Seed' not in k and 'FieldVisitor' not in k and all(p in k for p in parts)]
    return key


def read(at,n):
    off = im.offset(at)
    return im.data[off:off+n]


def binding(defs,obj,sym,rel,va):
    k = rel['symbol']
    out = dict(offset=rel['offset'],destination=hex(va))
    if va in GOT:
        a,pattern = GOT[va]
        check(rel['type']==9 and pattern in k and im.relative[va]==a and a in fdes,k)
        out['got_target'] = hex(a)
    elif va in CALLS:
        check(rel['type']==(2 if va==0x57a6f70 else 4) and CALLS[va] in k and va in fdes,k)
        out['source_length'] = defs[k][1]['st_size']
        out['target_length'] = fdes[va]['end']-va
    else:
        check(rel['type']==2,k)
        u,b = (obj,sym) if isinstance(sym['st_shndx'],int) else defs[k]
        raw = data(u,b)
        target = read(va,len(raw))
        out.update(source_data=raw.hex(),target_data=target.hex())
        if im.within(va,'.rodata'):
            check(raw and raw==target,('literal',hex(va)))
            return out
        check(im.within(va,'.data.rel.ro'),hex(va))
        (r,s), = refs(u,section(u,b))
        i = r['r_offset']
        check(r['r_info_type']==1 and not r['r_addend'] and i==(24 if va in METHODS else 0),k)
        ptr = im.relative[va+i]
        out.update(slot=hex(va+i),pointer=hex(ptr),symbol=name(u,s))
        if va in METHODS:
            method,text = METHODS[va]
            check(raw==target and ptr==method and method in fdes and '8Expected3fmt' in s.name,k)
            if text:
                m,n = defs[s.name]
                body,fields = extract(m,n)
                linked = read(method,fdes[method]['end']-method)
                (_,string),_ = refs(m,section(m,n))
                at = dest(linked,method,14)
                check(len(body)==21 and len(linked)==25 and fields[0]['offset']==6 and
                      linked[11:14]==bytes.fromhex('488d35') and linked[18:].hex()=='ba28000000ffe0'
                      and data(m,string)==text==read(at,40),s.name)
                out.update(source_method=body.hex(),target_method=linked.hex(),literal=text.decode(),
                           literal_va=hex(at))
        else:
            p,q = defs[s.name]
            literal = data(p,q)
            if va==0x649bab8:
                check(raw==target and raw[8:]==(24).to_bytes(8,'little') and
                      literal==read(ptr,24)==b'variant index 0 <= i < 3',k)
                out['range'] = literal.decode()
            else:
                check(va==0x649cef8 and raw[16:]==target[16:]==bytes.fromhex('4804000011000000'),k)
                path = read(ptr,int.from_bytes(target[8:16],'little'))
                check(len(literal)==int.from_bytes(raw[8:16],'little')+1 and
                      literal.endswith(b'/src/de/value.rs\0') and path.endswith(b'/src/de/value.rs')
                      and len(path)==64,k)
                out.update(source_path=literal[:-1].decode(),target_path_sha256=sha(path),
                           line=1096,column=17)
    return out


def measure(a,key,defs):
    obj,sym = defs[key]
    body,rel = extract(obj,sym)
    end = fdes[a]['end']
    target = read(a,end-a)
    check(len(body)==end-a,hex(a))
    stats = compare(body,target,rel)
    check(stats['relocation_qualified'],hex(a))
    row = dict(start=a,end=end,symbol=key,source_hex=body.hex(),target_hex=target.hex(),
               source_body_sha256=sha(body),target_body_sha256=sha(target),relocations=rel,**stats)
    if a in EXPECTED:
        row['unwind'] = cfi(obj,sym,im,fdes[a])
        row['bindings'] = []
        for j,(r,(_,s),v) in enumerate(zip(rel,refs(obj,section(obj,sym)),EXPECTED[a],strict=True)):
            i = r['offset']
            check(body[i:i+4]==bytes(4) and r['addend']==-4 and dest(target,a,i)==v,r)
            check(i in compare(body,target,rel[:j]+rel[j+1:])['non_relocation_difference_offsets'],r)
            row['bindings'].append(binding(defs,obj,s,r,v))
        for i in range(len(body)):
            bad = bytearray(target)
            bad[i] ^= 1
            moved = any(dest(bad,a,r['offset'])!=v for r,v in zip(rel,EXPECTED[a],strict=True))
            check(compare(body,bad,rel)['relocation_qualified']==moved,i)
    return row


def inspect(run):
    root = ROOT/(WORK/(run+'.path')).read_text().strip()
    defs = objects(root/'reader')
    keys = {CALLER: visitor(defs,'9any_inner'), MAP: visitor(defs,'9visit_map','9MapAccess'),
            STREAM: visitor(defs,'9visit_seq','9SeqAccess'),
            START: visitor(defs,'9visit_seq','15SeqDeserializer','6Copied')}
    parent = measure(CALLER,keys[CALLER],defs)
    calls = []
    for i,a in [(310,MAP),(511,STREAM),(1333,START)]:
        r, = [r for r in parent['relocations'] if r['offset']==i]
        t = bytes.fromhex(parent['target_hex'])
        check(r['type']==4 and r['symbol']==keys[a] and t[i-1]==232 and dest(t,CALLER,i)==a,r)
        calls.append(dict(site=hex(CALLER+i-1),target=hex(a),bytes=t[i-1:i+4].hex()))
    reader = measure(START,keys[START],defs)
    reader['source_offset'] = 0
    others = [parent,measure(MAP,keys[MAP],defs),measure(STREAM,keys[STREAM],defs)]
    for a in [LENGTH,UNIT]:
        k, = {r['symbol'] for r,v in zip(reader['relocations'],EXPECTED[START],strict=True) if v==a}
        others.append(measure(a,k,defs))
    controls = {}
    for case,n in [('newtype',763),('single',644),('renamed',650)]:
        objs = objects(root/case)
        sym = visitor(objs,'9visit_seq','15SeqDeserializer','6Copied')
        o,s = objs[sym]
        body,rel = extract(o,s)
        check(len(body)==n,case)
        controls[case] = dict(length=n,symbol=sym,source_hex=body.hex(),relocations=rel)
        if case=='renamed':
            check(body.hex()==reader['source_hex'] and rel[5]['offset']==206,case)
            (_,literal) = refs(o,section(o,s))[5]
            check(data(o,literal)==b'Other' and read(0x916187,5)==b'Child',case)
            controls[case].update(offset=206,source='Other',target='Child')
    return dict(sha256=own.SHA,records=[reader],caller_edges=calls,related=others,controls=controls)


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA,'node')
    fdes = {r['start']:r for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    doc = inspect('first')
    check(doc==inspect('second'),'repeat')
    print(own.SHA)
    for row in doc['records']+doc['related']:
        print(hex(row['start']),row['bytes'],row['raw_equal_bytes'],row['non_relocation_bytes'],
              len(row['relocations']),len(row.get('bindings',[])))
    print('controls',[(k,v['length']) for k,v in doc['controls'].items()])
    save('comparison.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode())
    save('bodies.bin',bytes.fromhex(doc['records'][0]['source_hex']))
