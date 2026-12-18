"""RE-001 #3929. Compare the FeeTracker and two descendants including table destinations."""
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-fee-insert'))
import fee
from fee import (tr, own, q, uw, sha, check, read, record, compare, extract,
                 helper, dest, refs, section, symbols)

F,U,T,H = 0x4a95b10,0x4a06570,0x48c18d0,0x30673b0
TYPES = {F:'10FeeTracker',U:'12UserFeeState',T:'8FeeTrial'}
TABLE = {F:0x895194,U:0x86d140,T:0x80b1e4}
SLOTS = {0x64e4a58:0x349a5e0,0x64e4a60:0x3485820,0x64e2580:0x348e980,
         0x64e3a30:0x346b310,0x64e3a38:0x33ca340,0x64e2228:0x3423120,
         0x64e34b0:0x342c8a0,0x64e34b8:0x345e880}
OPEN = {0x47e5be0,0x585ca80,0x52495a0,0x4875820,0x4877c60}


def save(name,buf):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(buf)
    check((HERE/name).read_bytes()==buf,name)
    print(name,sha(buf))


def find(folder):
    found = {}
    for path in sorted(folder.glob('seqmap_json_visitors-*.alt_state_decode-*.rcgu.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':
            continue
        o = tr.ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            n = s.name
            if not s['st_size'] or s['st_info']['type']!='STT_FUNC':
                continue
            for a,key in TYPES.items():
                if all(x in n for x in (key,'9any_inner','13ReadRefReader','11deserialize9___Visitor')):
                    check(a not in found,n)
                    found[a] = o,s,path
    return found


def dispatch(a,o,s,y,bases):
    u,z = q.resolve(o,y,fee.defs)
    group = refs(u,section(u,z))
    check(q.data(u,z)==bytes(4*len(group)),'unlinked table')
    starts = {pc for pc,_,_,_ in fee.MD.disasm_lite(read(a,tr.ends[a]-a),a)}
    data = read(TABLE[a],4*len(group))
    values = []
    for idx,(r,m) in enumerate(group):
        off = idx*4
        base = max(b for b in bases if b<=off)
        check(r['r_offset']==off and r['r_info_type']==2 and m['st_shndx']==s['st_shndx'],off)
        target = a+r['r_addend']-(off-base)
        actual = TABLE[a]+base+int.from_bytes(data[off:off+4],'little',signed=True)
        check(actual==target and actual in starts,(off,hex(target),hex(actual)))
        values.append(r['r_addend'])
    return dict(raw=data.hex(),addends=values,bases=bases)


def datum(o,y,v):
    if v in (0x6497718,0x649a3a8,0x649a3c0,0x649a3d8,0x649a3f0):
        return fee.datum(o,y,v)
    u,z = q.resolve(o,y,fee.defs)
    raw = q.data(u,z)
    check(raw==read(v,len(raw)) and raw,hex(v))
    if v in (0x6497d28,0x6497ce8,0x64978f8):
        (r,m), = refs(u,section(u,z))
        i = r['r_offset']
        check(r['r_info_type']==1 and r['r_addend']==0,hex(v))
        p = tr.im.relative[v+i]
        if v==0x64978f8:
            check(i==24 and len(raw)==32 and p==0x5c4f180 and 'Expected3fmt' in m.name,m.name)
            g,h = helper(u,m,fee.defs)
            code = q.data(g,h)
            check(not g.get_section_by_name('.rela'+section(g,h).name)
                  and code==read(p,tr.ends[p]-p),'Expected')
            return dict(raw=raw.hex(),method=hex(p),code=code.hex())
        text = q.data(*q.resolve(u,m,fee.defs))
        check(i==0 and len(raw)==16 and len(text)==int.from_bytes(raw[8:],'little') and
              text==read(p,len(text)),hex(p))
        return dict(raw=raw.hex(),pointer=hex(p),description=text.decode())
    return dict(literal=raw.hex())


def callee(o,y,v):
    u,z = helper(o,y,fee.defs)
    if v in OPEN:
        b,r = extract(u,z)
        t = read(v,tr.ends[v]-v)
        check(len(b)!=len(t),hex(v))
        return dict(symbol=z.name,source_hex=b.hex(),target_hex=t.hex(),relocations=r,status='extent')
    result = record(v,u,z)
    if v==0x5497a80:
        check('10FeeRateMap' in z.name and len(result['relocations'])==2,z.name)
        t = bytes.fromhex(result['target_hex'])
        (x,j),(r,m) = refs(u,section(u,z))
        check(x['r_offset']==11 and r['r_offset']==26 and dest(t,v,11)==0x929be6 and
              dest(t,v,26)==0x47c0210 and read(0x929be6,15)==q.data(*q.resolve(u,j,fee.defs))
              ==b'FeeRateMapSerde','rate calls')
        result['newtype'] = record(0x47c0210,*helper(u,m,fee.defs))
    return result


def run(a,entry):
    o,s,path = entry
    row = record(a,o,s)
    row['unwind'] = q.frame(path,s,a)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    rel = row['relocations']
    bases = sorted({r['addend']+4 for r in rel if r['type']==2 and
                    dest(t,a,r['offset'])==TABLE[a]+r['addend']+4})
    check(bases[:4]==[0,900,972,1872],bases)
    bindings,targets,seen = {},{},{}
    for x,(_,y) in zip(rel,refs(o,section(o,s)),strict=True):
        i,k,n = x['offset'],x['type'],x['symbol']
        v = dest(t,a,i)
        targets[str(i)] = hex(v)
        check(b[i:i+4]==bytes(4) and seen.setdefault(v,n)==n,(i,n))
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,rel)['relocation_qualified'],i)
        if k==2 and v-TABLE[a] in bases:
            check(x['addend']==v-TABLE[a]-4 and n==seen[TABLE[a]],i)
            if v==TABLE[a]:
                bindings[hex(v)] = dispatch(a,o,s,y,bases)
            continue
        check(x['addend']==-4,i)
        if hex(v) in bindings:
            continue
        if k==2 and v!=0x5616320:
            d = datum(o,y,v)
        elif k==9 and v==0x64df508:
            check(n=='memcpy',n)
            fee.imported(v,6,n)
            d = dict(external=n)
        elif k==9 and v in SLOTS:
            check('7any_num' in n and tr.im.relative[v]==SLOTS[v],n)
            d = callee(o,y,SLOTS[v])
        elif k==9:
            label,fn = fee.SLOTS[v]
            check(tr.im.relative[v]==fn and label in n,n)
            d = dict(function=hex(fn),end=hex(tr.ends[fn]))
        elif k==4 and n=='_Unwind_Resume':
            check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,n)
            fee.imported(0x64ee178,7,n)
            d = dict(plt=n)
        else:
            check((k==4 and t[i-1]==232) or (k==2 and v==0x5616320),i)
            d = callee(o,y,v)
        bindings[hex(v)] = d
    for i in (0,39,len(b)-6):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
    row.update(bindings=bindings,targets=targets)
    return row


def directory(model,run='first'):
    return ROOT/(ROOT/f'work/l1-fee-{model}/{run}.path').read_text().strip()/'release/deps'


def build(model,which,items):
    folder = directory(model,which)
    fee.defs = tr.find(folder)[2]
    found = find(folder)
    rows = [run(a,found[a]) for a in items]
    return fee.names(rows)


def control(model,a):
    o,s,_ = find(directory(model))[a]
    b,r = extract(o,s)
    t = read(a,tr.ends[a]-a)
    result = compare(b,t,r)
    want = {F:[2043,2354],T:[3663,3667]}[a]
    check(result['non_relocation_difference_offsets']==want,'negative control')
    print(model,hex(a),want,[(b[i],t[i]) for i in want])
    return fee.names(dict(source_hex=b.hex(),relocations=r,**result))


def held(user):
    # Check the alternative UserFeeState FDE and its different cleanup independently.
    o,s,p = find(directory('rates'))[U]
    row = record(H,o,s)
    row['unwind'] = q.frame(p,s,H)
    t = bytes.fromhex(row['target_hex'])
    check(row['source_hex']==user['source_hex'],'twin')
    calls = {i:dest(t,H,int(i)) for i in user['targets']}
    check(calls['589']==calls['2615']==0x36a5440 and calls['4405']==0x2f95c80
          and calls['2196']==calls['5656']==0x451b950,'sibling')
    indices = [i for i,v in user['targets'].items() if v=='0x48736b0']
    check(indices and all(calls[i]==0x30273d0 for i in indices),'cleanup')
    d = user['bindings']['0x48736b0']
    b = bytes.fromhex(d['source_hex'])
    other = read(0x30273d0,tr.ends[0x30273d0]-0x30273d0)
    check(len(b)==len(other)==56,'drop bounds')
    result = compare(b,other,d['relocations'])
    check(len(result['non_relocation_difference_offsets'])==2,'drop differences')
    print('held',hex(H),indices,result['non_relocation_difference_offsets'])
    row.update(targets={i:hex(v) for i,v in calls.items()},
               cleanup=dict(target_hex=other.hex(),**result))
    return fee.names(row)


def main():
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'wrong target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    q.frames = uw.load_target()
    print(own.SHA)
    records = []
    for model,items in [('tracker',[F]),('rates',[U,T])]:
        rows = build(model,'first',items)
        check(directory(model)!=directory(model,'second') and rows==build(model,'second',items),model)
        records.extend(rows)
    tracker,user,trial = records
    check(tracker['targets']['2061']=='0x91bfdb' and tracker['targets']['2372']=='0x4590a8'
          and tracker['targets']['11369']=='0x488f530' and tracker['targets']['11509']=='0x488e910','units')
    check(user['targets']['589']==user['targets']['2615']==trial['targets']['2796']=='0x5497a80','rates')
    option = user['bindings']['0x4d44870']
    t = bytes.fromhex(option['target_hex'])
    off, = [r['offset'] for r in option['relocations'] if dest(t,0x4d44870,r['offset'])==T]
    print('option to trial',off)
    bodies = bytearray()
    for r in records:
        a = r['start']
        r['source_offset'] = len(bodies)
        bodies.extend(bytes.fromhex(r['source_hex']))
        bindings = r['bindings']
        misses = {int(v,16) for v,d in bindings.items() if d.get('status')=='extent'}
        check(misses==(OPEN if a==F else set()),hex(a))
        print(hex(a),hex(r['end']),r['end']-a,r['raw_equal_bytes'],r['non_relocation_bytes'],
              len(r['relocations']),len(r['unwind']['sites'] or []),len(bindings[hex(TABLE[a])]['addends']),
              sum('start' in d for d in bindings.values()),len(misses))
        for v in sorted(misses):
            print('extent',hex(v),len(bindings[hex(v)]['source_hex'])//2,tr.ends[v]-v)
    doc = dict(sha256=own.SHA,records=records,held=held(user),
               controls=[control('named16',F),control('split',T)])
    save('bodies.bin',bytes(bodies))
    save('census.json',(json.dumps(doc,separators=(',',':'),sort_keys=True)+'\n').encode())


if __name__=='__main__':
    main()
