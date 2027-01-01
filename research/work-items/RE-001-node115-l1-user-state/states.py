"""Verify both pretty JSON FDEs and their distinct relocation bindings."""
from pathlib import Path
import re
import sys
import json
from collections import Counter

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-vault-json'))
from readers import (ROOT, own, sha, check, symbols, ELFFile, extract, compare, dest,
                     data, refs, section, resolve, uw)

WORK = ROOT/'work/l1-user-state'
LEFT, RIGHT = 0x44a7170, 0x4d7f660
NAMES = ['serialize_key', 'FollowerOwnership', 'write_i64', 'collect_str',
         'SerializeStruct$GT$3end', 'do_reserve_and_handle']
CALLS = {LEFT: [0x4713ba0,0x44a6f30,0x41d5380,0x4592eb0,0x44f4f10,0x43bd910],
         RIGHT:[0x510d230,0x4d7f170,0x51325f0,0x4fcd720,0x4e0b200,0x5963a10]}
KEYS = {85:b'o',189:b'n',285:b'v',410:b'l',546:b'internal error: entered unreachable code'}
LOCS = {553:(664,42),745:(2022,9)}
GOT = {0x64df730:('panicking5panic',0x1680e60),0x64df520:('add_overflow',0x1681da0)}


def save(file,raw):
    if sys.argv[1:]==['--write']:
        (HERE/file).write_bytes(raw)
    check((HERE/file).read_bytes()==raw,file)
    print(file,sha(raw))


def read(v,n):
    off = im.offset(v)
    return im.data[off:off+n]


def find(folder):
    defs,entries = {},[]
    for path in sorted(folder.glob('hl_node115_vaults_user_state-*.rcgu.o')):
        if not path.read_bytes().startswith(b'\x7fELF'):
            continue
        o = ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            if not s['st_size'] or not s.name:
                continue
            if s['st_info']['bind']!='STB_LOCAL':
                defs.setdefault(s.name,[]).append((o,s,path))
            if s['st_size']>3 and 'VaultUserState$GT$9serialize' in s.name and any(
                'serialize_key' in r['symbol'] for r in extract(o,s)[1]):
                entries.append((o,s,path))
    entry, = entries
    return entry,defs


def datum(i,v,o,y,defs):
    o,y = resolve(o,y,defs)
    blob = data(o,y)
    if i in KEYS:
        check(im.within(v,'.rodata') and blob==KEYS[i]==read(v,len(blob)),(i,blob))
        return dict(literal=blob.decode())
    check(i in LOCS and im.within(v,'.data.rel.ro') and len(blob)==24,i)
    (rel,q), = refs(o,section(o,y))
    check(rel['r_info_type']==1 and rel['r_offset']==rel['r_addend']==0,i)
    raw = read(v,24)
    def name(b):
        return b.split(b'/src/')[-1]==b'ser.rs' and b'serde_json' in b
    src = data(*resolve(o,q,defs))[:int.from_bytes(blob[8:16],'little')]
    linked = read(im.relative[v],int.from_bytes(raw[8:16],'little'))
    line,col = LOCS[i]
    check(src.endswith(b'/json/src/ser.rs') and name(linked) and raw[16:]==blob[16:]==
          line.to_bytes(4,'little')+col.to_bytes(4,'little'),(i,src,linked))
    return dict(file='serde_json/src/ser.rs',line=line,column=col,
                pointer=hex(im.relative[v]),target_path_sha256=sha(linked))


def stable(symbol):
    # Disambiguators depend on the temporary Cargo paths.
    symbol = re.sub(r'\.llvm\.[0-9]+$', '',symbol)
    symbol = re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.',symbol)
    return re.sub(r'17h[0-9a-f]{16}E$', '',symbol)


def canonical(rel):
    return [dict(r,symbol=stable(r['symbol'])) for r in rel]


def body(a,entry,defs):
    o,s,path = entry
    b,rel = extract(o,s)
    t = read(a,ends[a]-a)
    check(len(t)==len(b)==755 and len(rel)==23,'extent')
    result = compare(b,t,rel)
    check(result['relocation_qualified'],hex(a))
    have = uw.Object(path.read_bytes()).frame(s['st_shndx'],0)
    want = frames.frame(a)
    check(not uw.differences(have,want) and have['sites']==want['sites'],'CFI')
    frame = {k:(v.hex() if isinstance(v,bytes) else v) for k,v in want.items()}
    sites,details,bases = {},{},{}
    calls = dict(zip(CALLS[a],NAMES,strict=True))
    for r,(_,y) in zip(rel,refs(o,section(o,s)),strict=True):
        i,k,sym = r['offset'],r['type'],r['symbol']
        v = dest(t,a,i)
        check(k in (2,4,9) and b[i:i+4]==bytes(4) and r['addend']==-4 and
              bases.setdefault(sym,v)==v and t[i:i+4]!=bytes(4),i)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,rel)['relocation_qualified'],i)
        sites.setdefault(hex(v),[]).append(i)
        if k==2:
            d = datum(i,v,o,y,defs)
        else:
            if k==9:
                name,fn = GOT[v]
                check(im.relative[v]==fn and name in sym,i)
            else:
                fn = v
                check(calls[v] in sym and t[i-1]==0xe8,sym)
            d = dict(function=hex(fn),end=hex(ends[fn]))
        check(details.setdefault(hex(v),d)==d,i)
    check(calls.keys()|GOT.keys()<=set(bases.values()) and len(bases)==len(details),'binding')
    mask = {i for r in rel for i in range(r['offset'],r['offset']+4)}
    for i in set(range(len(t)))-mask:
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
    return dict(start=a,end=ends[a],symbol=stable(s.name),source_hex=b.hex(),target_hex=t.hex(),
                source_body_sha256=sha(b),target_body_sha256=sha(t),source_offset=0,
                relocations=canonical(rel),destinations=details,sites=sites,unwind=frame,**result)


def build(folder):
    entry,defs = find(folder)
    return [body(a,entry,defs) for a in CALLS]


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA,'digest')
    ends = {r['start']:r['end'] for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    frames = uw.load_target()
    first,second = [ROOT/(WORK/(run+'.path')).read_text().strip() for run in ('first','second')]
    records = build(first/'build/release/deps')
    other=build(second/'build/release/deps')
    check(records==other,'repeat')
    (o,s,_),_ = find(first/'control')
    b,r = extract(o,s)
    check(len(b)==764,'control')
    print(own.SHA,'control',len(b),sha(b))
    for row in records:
        print(hex(row['start']),hex(row['end']),row['raw_equal_bytes'],row['equal_non_relocation_bytes'],
              Counter(i['type'] for i in row['relocations']),len(row['sites']))
    check(records[0]['source_hex']==records[1]['source_hex'],'one object')
    doc = dict(sha256=own.SHA,records=records,control=dict(source_hex=b.hex(),relocations=canonical(r)))
    save('comparison.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode())
    save('bodies.bin',bytes.fromhex(records[0]['source_hex']))
