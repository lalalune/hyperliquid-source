"""RE-001 #3929. Verify the other Vault decoder, tracking placements by symbol."""
import sys
from pathlib import Path
from collections import Counter
import json

HERE = Path(__file__).resolve().parent
for packet in ('vault-lockup','tracker-bytes'):
    sys.path.insert(0,str(HERE.parent/('RE-001-node115-l1-'+packet)))
import lockup as old
import tracker
from tracker import (ROOT, own, sha, check, symbols, ELFFile, extract, compare, dest,
                     refs, section, data, resolve, imported, uw)

START,END,TABLE = 0x1aec430,0x1af01a2,0x560690
WORK = ROOT/'work/l1-vault-twin'


def save(file,raw):
    if sys.argv[1:]==['--write']:
        (HERE/file).write_bytes(raw)
    check((HERE/file).read_bytes()==raw,file)
    print(file,sha(raw))


def find(folder):
    matches = []
    for path in folder.glob('seqmap_json_visitors-*.rcgu.o'):
        raw = path.read_bytes()
        if not raw.startswith(b'\x7fELF') or b'5VaultN' not in raw:
            continue
        o = ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            if (s['st_size'] and '9any_inner' in s.name and '5VaultN' in s.name
                    and '11deserialize9___Visitor' in s.name and s['st_info']['type']=='STT_FUNC'):
                matches.append((o,s,path))
    entry, = matches
    return entry


def check_data(o,y,v,defs):
    u,z = resolve(o,y,defs)
    if v in (0x641ccb0,0x641ceb0):
        raw = data(u,z)
        (r,k), = refs(u,section(u,z))
        literal = data(*resolve(u,k,defs))
        ptr = old.im.relative[v]
        check(r['r_info_type']==1 and not r['r_offset'] and not r['r_addend'] and
              raw==old.read(v,len(raw)) and literal==old.read(ptr,len(literal)) and
              int.from_bytes(raw[8:16],'little')==len(literal) and
              literal=={0x641ccb0:b'failed to fill whole buffer',
                        0x641ceb0:b'struct Vault with 13 elements'}[v],hex(v))
        return dict(slot=hex(v),pointer=hex(ptr),literal=literal.decode(),raw=raw.hex())
    return old.datum(u,z,v)


def run(folder):
    o,s,path = find(folder)
    _,_,defs = tracker.find(folder)
    old.symbol = s.name
    b,rel = extract(o,s)
    check(len(b)==15730 and len(rel)==237 and b.hex()==peer['source_hex'],'compiled twin')
    row = tracker.record(START,o,s)
    target = old.target
    have = uw.Object(path.read_bytes()).frame(s['st_shndx'],0)
    want = tracker.frames.frame(START)
    check(not uw.differences(have,want) and have['sites']==want['sites'] and len(have['sites'])==47,'CFI')
    frame = {k:(v.hex() if isinstance(v,bytes) else v) for k,v in want.items()}
    sites,details,bases,correspondence = {},{},{},{}
    for x,other,(_,y) in zip(rel,peer['relocations'],refs(o,section(o,s)),strict=True):
        i,kind,k,add = x['offset'],x['type'],x['symbol'],x['addend']
        v = dest(target,START,i)-add-4
        w = dest(bytes.fromhex(peer['target_hex']),peer['start'],i)-add-4
        check(all(x[j]==other[j] for j in ('offset','type','width','addend')) and
              kind in (2,4,9) and b[i:i+4]==bytes(4) and bases.setdefault(k,v)==v and
              correspondence.setdefault(hex(w),hex(v))==hex(v),i)
        check(add==-4 or (v==TABLE and add+4 in old.BASES),x)
        bad = bytearray(target)
        bad[i] ^= 1
        check(dest(bad,START,i)-add-4!=v and compare(b,bad,rel)['relocation_qualified'],i)
        sites.setdefault(hex(v),[]).append(i)
        if hex(v) in details:
            continue
        if v==0x64df508:
            check(kind==9 and k=='memcpy',k)
            imported(v,6,k)
            d = dict(import_name=k)
        elif v==0x63f0a50:
            check(k=='_Unwind_Resume' and kind==4 and old.read(v,2)==b'\xff\x25' and
                  dest(old.read(v,6),v,2)==0x64ee178,k)
            imported(0x64ee178,7,k)
            d = dict(plt=k)
        elif kind in (4,9) or v in old.ends:
            fn = old.im.relative[v] if kind==9 else v
            check(fn in old.ends,hex(fn))
            d = dict(function=hex(fn),end=hex(old.ends[fn]))
        else:
            d = check_data(o,y,v,defs)
        details[hex(v)] = d
    check(len(bases)==len(details)==len(correspondence)==66,'destinations')
    check(sites['0x1994cc0']==[4043,11810] and sites['0x2787c20']==[7269] and
          sites['0x5c8793']==[7251,12568] and old.read(0x5c8793,15)==b'lockup_duration','contract')
    check(old.arguments(target,rel)==old.arguments(b,rel)==list(range(9))+[10],'lengths')
    check(details[hex(TABLE)]['offsets']==peer['destinations'][hex(old_table)]['offsets'],'switch')
    for i in [0,0x1c5f,0x39ff,len(b)-5]:
        bad = bytearray(target)
        bad[i] ^= 1
        check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
    row.update(source_offset=0,destinations=details,sites=sites,unwind=frame,correspondence=correspondence)
    return row


if __name__=='__main__':
    old_table = old.TABLE
    peer = json.loads((old.HERE/'comparison.json').read_text())['records'][0]
    old.im = tracker.im = own.Image(own.TARGET.read_bytes())
    check(sha(old.im.data)==own.SHA,'node')
    old.ends = tracker.ends = {r['start']:r['end'] for r in own.fde_extents(old.im.data)[1] if r['section']=='.text'}
    check(old.ends[START]==END and old.ends[peer['start']]==peer['end'] and
          old.read(peer['start'],15730).hex()==peer['target_hex'],'FDE')
    old.START,old.END,old.TABLE,old.target = START,END,TABLE,old.read(START,15730)
    tracker.frames = uw.load_target()
    first,second = [ROOT/(WORK/(n+'.path')).read_text().strip()/'release/deps' for n in ('first','second')]
    result = run(first)
    check(first!=second and result==run(second),'repeat')
    before = ROOT/(tracker.WORK/'first.path').read_text().strip()/'release/deps'
    u,z,_ = find(before)
    b,m = extract(u,z)
    lengths = old.arguments(b,m)
    check(len(b)==15700 and lengths==list(range(8))+[10],'default')
    control = dict(symbol=z.name,source_hex=b.hex(),relocations=m,lengths=lengths)
    print(own.SHA,hex(START),hex(END))
    print(result['bytes'],result['raw_equal_bytes'],result['equal_non_relocation_bytes'],
          Counter(x['type'] for x in result['relocations']))
    print('default',len(b),lengths,'destinations',len(result['sites']),'LSDA',len(result['unwind']['sites']))
    save('comparison.json',(json.dumps(dict(sha256=own.SHA,records=[result],control=control),indent=2, sort_keys=True)+'\n').encode())
    save('bodies.bin',bytes.fromhex(result['source_hex']))
