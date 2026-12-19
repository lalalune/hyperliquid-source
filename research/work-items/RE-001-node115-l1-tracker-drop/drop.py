"""RE-001 #3929. Resolve the FeeTracker reader's destructor and its bucket drop."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-fee-tracker'))
from read_fee import (tr, own, q, uw, sha, check, read, record, compare, extract,
                      helper, dest, refs, section, symbols, fee, find, F)

from pair.verify import name
A, B = 0x4875820, 0x5b1f110


def save(name,buf):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(buf)
    check((HERE/name).read_bytes()==buf,name)
    print(name,sha(buf))


def shorter(v,u,z):
    b,r = extract(u,z)
    t = read(v,tr.ends[v]-v)
    check((len(b),len(t))=={A:(1297,1409),B:(162,172)}[v],(hex(v),len(b)))
    return dict(symbol=z.name,source_hex=b.hex(),target_hex=t.hex(),relocations=r,status='extent')


def inspect(a,o,s,defs):
    row = record(a,o,s)
    row['unwind'] = q.frame(Path(o.stream.name),s,a)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    rel = row['relocations']
    seen,bindings,targets = {},{},{}
    for x,(_,y) in zip(rel,refs(o,section(o,s)),strict=True):
        i,k,n = x['offset'],x['type'],x['symbol']
        v = dest(t,a,i)
        check(x['addend']==-4 and b[i:i+4]==bytes(4) and seen.setdefault(v,n)==n,i)
        targets[str(i)] = hex(v)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,rel)['relocation_qualified'],i)
        if k==2:
            check(v in (0x649e8b8,0x649ea60),hex(v))
            d = q.location(o,y,v,defs,False)
            d.pop('source_sha256')
            d['source_line_column'] = d.pop('source')[32:]
        elif k==9:
            label,fn = tr.GOT[v]
            check(tr.im.relative[v]==fn and fn in tr.ends and label in n,n)
            d = dict(function=hex(fn),end=hex(tr.ends[fn]))
        elif k==4 and n=='_Unwind_Resume':
            check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,n)
            fee.imported(0x64ee178,7,n)
            d = dict(plt=n)
        else:
            check(k==4 and t[i-1] in (232,233) and v in tr.ends,hex(v))
            u,z = helper(o,y,defs)
            d = shorter(v,u,z) if v==B else record(v,u,z)
        check(bindings.setdefault(hex(v),d)==d,hex(v))
    for i in (0,80,len(t)-5):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
    row.update(bindings=bindings,targets=targets)
    return row


def build(folder,units):
    defs = tr.find(folder)[2]
    o,s,_ = find(folder)[F]
    # Follow the parent symbol rather than selecting by matching length.
    drops = [helper(o,y,defs) for _,y in refs(o,section(o,s))
             if '13drop_in_placeNt' in name(o,y) and '10FeeTracker' in name(o,y)]
    check(len(drops)==2 and drops[0][1].name==drops[1][1].name,'reader destructor')
    u,z = drops[0]
    if units==16:
        parent = record(F,o,s)
        calls = [x['offset'] for x in parent['relocations']
                 if dest(bytes.fromhex(parent['target_hex']),F,x['offset'])==A]
        check(calls==[12059,13515],calls)
        row = inspect(A,u,z,defs)
        check(row['targets']['289']==row['targets']['1297']==hex(B),'bucket calls')
        return fee.names(row)
    miss = shorter(A,u,z)
    buckets = [helper(u,y,defs) for _,y in refs(u,section(u,z))
               if '13drop_in_placeINt' in name(u,y) and '6Bucket' in name(u,y) and '12FeeUserState' in name(u,y) and '3vec3Vec' not in name(u,y)]
    check(len(buckets)==2 and buckets[0][1].name==buckets[1][1].name,'bucket')
    row = inspect(B,*buckets[0],defs)
    return fee.names(dict(bucket=row,tracker=miss))


def get(units):
    root = ROOT/f'work/l1-tracker-drop-{units}'
    dirs = [ROOT/(root/(key+'.path')).read_text().strip()/'release/deps' for key in ('first','second')]
    row = build(dirs[0],units)
    check(dirs[0]!=dirs[1] and row==build(dirs[1],units),units)
    return row


def main():
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'wrong target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    q.frames = uw.load_target()
    print(own.SHA)
    row = get(16)
    alternative = get(8)
    bucket = alternative['bucket']
    check(row['bindings'][hex(B)]['symbol']==bucket['symbol'],'bucket identity')
    check(row['symbol']==alternative['tracker']['symbol'],'tracker identity')
    for d in (row,bucket):
        print(hex(d['start']),hex(d['end']),d['symbol'])
        print(d['end']-d['start'],d['raw_equal_bytes'],d['non_relocation_bytes'],
              len(d['relocations']),len(d['unwind']['sites'] or []))
        for key,r in sorted(d['bindings'].items()):
            print(key,[int(i) for i,t in d['targets'].items() if t==key],
                  r.get('status','match'),r.get('symbol',r))
    row['source_offset'] = 0
    doc = dict(sha256=own.SHA,records=[row],other_context=alternative)
    save('bodies.bin',bytes.fromhex(row['source_hex']))
    save('census.json',(json.dumps(doc,separators=(',',':'),sort_keys=True)+'\n').encode())


if __name__=='__main__':
    main()
