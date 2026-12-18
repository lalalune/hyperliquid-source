"""RE-001 #3929. Check the alternate rmp-serde cleanup ABI and both of its fee callers."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = ROOT/'research/work-items/RE-001-node115-l1-fee-tracker'
sys.path.insert(0,str(PREV))
import read_fee as base
from read_fee import (fee, tr, own, q, uw, sha, check, read, record, compare, extract,
                      helper, dest, refs, section)

USER, TRIAL, ERROR, IO = 0x30673b0,0x31d8560,0x30273d0,0x3025e80
base.TABLE.update({USER:0x66a718,TRIAL:0x6d79ec,ERROR:0x659474})


def save(name,buf):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(buf)
    check((HERE/name).read_bytes()==buf,name)
    print(name,sha(buf))


def cleanup(u,z):
    row = record(ERROR,u,z)
    t = bytes.fromhex(row['target_hex'])
    table,io,alloc = refs(u,section(u,z))
    check([(r['r_offset'],r['r_info_type'],r['r_addend']) for r,y in (table,io,alloc)]
          ==[(12,2,-4),(30,4,-4),(51,9,-4)],'cleanup fields')
    check(dest(t,ERROR,12)==base.TABLE[ERROR] and dest(t,ERROR,30)==IO and
          t[25:30].hex()=='4883c708e9','address of IO variant')
    check(dest(t,ERROR,51)==0x64df4a0 and tr.im.relative[0x64df4a0]==0x635de30 and
          '_rjem_sdallocx' in alloc[1].name,'deallocator')
    row['dispatch'] = base.dispatch(ERROR,u,z,table[1],[0])
    check(len(row['dispatch']['addends'])==7,'error tags')
    g,h = helper(u,io[1],fee.defs)
    row['io'] = record(IO,g,h)
    raw = bytes.fromhex(row['io']['target_hex'])
    imports = []
    for x in row['io']['relocations']:
        v = dest(raw,IO,x['offset'])
        check(x['addend']==-4,x)
        if x['type']==9:
            check(v==0x64df4a0 and '_rjem_sdallocx' in x['symbol'],hex(v))
        else:
            check(x['type']==4 and x['symbol']=='_Unwind_Resume' and v==0x63f0a50,hex(v))
        imports.append(v)
    check(imports.count(0x64df4a0)==4 and imports.count(0x63f0a50)==1,'IO calls')
    row['io']['targets'] = list(map(hex,imports))
    return row


def binding(o,y,v,k,n):
    if k==2 and v in (0x64622f0,0x6464f60,0x6464f78,0x6464f90,0x6464fa8):
        return fee.datum(o,y,v)
    if k==2 and v in (0x6462940,0x64624d0):
        u,z = q.resolve(o,y,fee.defs)
        raw = q.data(u,z)
        (r,m), = refs(u,section(u,z))
        check(raw==read(v,len(raw)) and r['r_info_type']==1 and not r['r_addend'],hex(v))
        if v==0x6462940:
            p = tr.im.relative[v]
            text = b'struct FeeTrial with 3 elements'
            check(not r['r_offset'] and int.from_bytes(raw[8:],'little')==len(text) and
                  read(p,len(text))==q.data(*q.resolve(u,m,fee.defs))==text,'description')
            return dict(raw=raw.hex(),pointer=hex(p),text=text.decode())
        check(len(raw)==32 and r['r_offset']==24 and tr.im.relative[v+24]==0x5c4f180
              and 'Expected3fmt' in m.name,'vtable')
        g,h = helper(u,m,fee.defs)
        code = q.data(g,h)
        check(code==read(0x5c4f180,tr.ends[0x5c4f180]-0x5c4f180),'formatter')
        return dict(raw=raw.hex(),method='0x5c4f180',code=code.hex())
    if k==2 and v!=0x46dd7f0:
        return base.datum(o,y,v)
    if k==9:
        if v in base.SLOTS:
            check('7any_num' in n and tr.im.relative[v]==base.SLOTS[v],n)
            return record(base.SLOTS[v],*helper(o,y,fee.defs))
        label,fn = fee.SLOTS[v]
        check(tr.im.relative[v]==fn and label in n,n)
        return dict(function=hex(fn))
    if k==4 and n=='_Unwind_Resume':
        check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,n)
        fee.imported(0x64ee178,7,n)
        return dict(plt=n)
    u,z = helper(o,y,fee.defs)
    if v==ERROR:
        return cleanup(u,z)
    return record(v,u,z)


def reader(a,entry):
    o,s,path = entry
    row = record(a,o,s)
    row['unwind'] = q.frame(path,s,a)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    rel = row['relocations']
    bases = [0,900,972,1872]+([1948,2024,2100] if a==USER else [])
    targets,bindings,seen = {},{},{}
    table = base.TABLE[a]
    for x,(_,y) in zip(rel,refs(o,section(o,s)),strict=True):
        i,k,n = x['offset'],x['type'],x['symbol']
        v = dest(t,a,i)
        targets[str(i)] = hex(v)
        check(b[i:i+4]==bytes(4) and seen.setdefault(v,n)==n,(i,n))
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,rel)['relocation_qualified'],i)
        if k==2 and v-table in bases:
            check(x['addend']==v-table-4 and n==seen[table],i)
            if v==table:
                bindings[hex(v)] = base.dispatch(a,o,s,y,bases)
            continue
        check(x['addend']==-4 and (k in (2,9) or (k==4 and t[i-1]==232)),i)
        if hex(v) not in bindings:
            bindings[hex(v)] = binding(o,y,v,k,n)
    check(all(table+off in seen for off in bases),'bases')
    check(list(targets.values()).count(hex(ERROR))==6,'cleanup references')
    for i in (0,39,len(t)-6):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
    row.update(bindings=bindings,targets=targets)
    return row


def build(folder):
    fee.defs = tr.find(folder)[2]
    found = base.find(folder)
    rows = [reader(USER,found[base.U]),reader(TRIAL,found[base.T])]
    user,trial = (r['bindings'] for r in rows)
    check(user[hex(ERROR)]==trial[hex(ERROR)],'same cleanup')
    option = user['0x451b950']
    check(dest(bytes.fromhex(option['target_hex']),0x451b950,183)==TRIAL,'option')
    rate = user['0x36a5440']
    check(rate==trial['0x36a5440'],'rates')
    b = bytes.fromhex(rate['target_hex'])
    check(dest(b,0x36a5440,11)==0x79d4bf and read(0x79d4bf,15)==b'FeeRateMapSerde'
          and dest(b,0x36a5440,26)==0x2f58790,'rate name and reader')
    check(rows[0]['targets']['4405']=='0x2f95c80' and rows[1]['targets']['4707']=='0x2f919a0','visitors')
    return fee.names(rows)


def main():
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'node')
    tr.ends = dict(own.load_fdes(tr.im.data))
    q.frames = uw.load_target()
    print(own.SHA)
    folders = [base.directory('addrmod',k) for k in ('first','second')]
    records = build(folders[0])
    check(folders[0]!=folders[1] and records==build(folders[1]),'rebuild')
    prior = json.loads((PREV/'census.json').read_bytes())
    bodies = bytearray()
    for r,old in zip(records,prior['records'][1:],strict=True):
        b = bytes.fromhex(r['source_hex'])
        r['source_offset'] = len(bodies)
        bodies.extend(b)
        a = r['start']
        t = bytes.fromhex(r['target_hex'])
        check(b.hex()==old['source_hex'] and t!=bytes.fromhex(old['target_hex']),'contexts')
        drop = r['bindings'][hex(ERROR)]
        other = old['bindings']['0x48736b0']
        test = compare(bytes.fromhex(other['source_hex']),bytes.fromhex(drop['target_hex']),other['relocations'])
        check(test['non_relocation_difference_offsets']==[26,27],'wrong cleanup')
        print(hex(a),hex(r['end']),len(b),r['raw_equal_bytes'],r['non_relocation_bytes'],
              len(r['relocations']),len(r['unwind']['sites'] or []),
              len(r['bindings'][hex(base.TABLE[a])]['addends']),
              sum('start' in d for d in r['bindings'].values()))
    print('cleanup',drop['source_body_sha256'],drop['io']['source_body_sha256'])
    save('bodies.bin',bytes(bodies))
    doc = dict(records=records,sha256=own.SHA)
    save('census.json',(json.dumps(doc,separators=(',',':'),sort_keys=True)+'\n').encode())


if __name__=='__main__':
    main()
