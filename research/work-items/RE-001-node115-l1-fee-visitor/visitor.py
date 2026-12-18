"""Separate the outer FeeUserState visitor from its optional UserFeeState field."""
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = ROOT/'research/work-items/RE-001-node115-l1-fee-insert'
sys.path.insert(0,str(PREV))
import fee
from fee import tr, own, q, uw, sha, check, read, record, compare, extract, helper, dest, refs, section, symbols
A,P,B = 0x47e4d60,0x4b34790,0x4a06570
DIRECT = {0x5892620:'4Date',0x5246190:'4drop',0x5896d80:'4User',0x5897710:'12UserFeeState',
          0x589adc0:'4Usery',0x5895340:'14UserTokenState',0x487e1c0:'drop_in_place'}


def save(name,buf):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(buf)
    check((HERE/name).read_bytes()==buf,name)
    print(name,sha(buf))


def run(folder,inner):
    fee.defs = defs = tr.find(folder)[2]
    found = {}
    for path in sorted(folder.glob('seqmap_json_visitors-*.alt_state_decode-*.rcgu.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':
            continue
        o = tr.ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            n = s.name
            if not s['st_size'] or s['st_info']['type']!='STT_FUNC' or '12FeeUserState' not in n:
                continue
            if '9any_inner' in n and '13ReadRefReader' in n and '11deserialize9___Visitor' in n:
                a = P
            elif '9visit_seq' in n and '6Copied' in n and '15SeqDeserializer' in n and '9___Visitor' in n:
                a = A
            else:
                continue
            check(a not in found,n)
            found[a] = o,s,path
    o,s,path = found[A]
    c,h,parent = found[P]
    row = record(A,o,s)
    row['unwind'] = q.frame(path,s,A)
    parent_row = record(P,c,h)
    parent_row['unwind'] = q.frame(parent,h,P)
    t = bytes.fromhex(parent_row['target_hex'])
    for i,a in [(4935,B),(5377,A)]:
        (r,y), = [(r,y) for r,y in refs(c,section(c,h)) if r['r_offset']==i]
        u,z = helper(c,y,defs)
        check(r['r_info_type']==4 and r['r_addend']==-4 and dest(t,P,i)==a and t[i-1]==232,i)
        if a==A:
            check(z.name==s.name and extract(u,z)==extract(o,s),'visitor')
        else:
            code,rel = extract(u,z)
            check('12UserFeeState' in z.name and len(code)==inner and tr.ends[B]-B==7199,'inner')
            parent_row['inner'] = dict(source_hex=code.hex(),target_hex=read(B,7199).hex(),relocations=rel)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    details = {}
    for x,(_,y) in zip(row['relocations'],refs(o,section(o,s)),strict=True):
        i,k,n = x['offset'],x['type'],x['symbol']
        v = dest(t,A,i)
        check(b[i:i+4]==bytes(4) and x['addend']==-4,i)
        if k==4 and n=='_Unwind_Resume':
            check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,n)
            q.imported(0x64ee178,7,n)
            d = dict(plt=n)
        elif k==4:
            check(DIRECT[v] in n and t[i-1]==232,n)
            u,z = helper(o,y,defs)
            code,rel = extract(u,z)
            target = read(v,tr.ends[v]-v)
            d = dict(source_hex=code.hex(),target_hex=target.hex(),relocations=rel)
            check(len(code)==len(target),hex(v))
            d.update(compare(code,target,rel))
            check(d['relocation_qualified'],hex(v))
        elif k==9:
            label,fn = fee.SLOTS[v]
            check(tr.im.relative[v]==fn and label in n,n)
            d = dict(function=hex(fn),end=hex(tr.ends[fn]))
        else:
            check(k==2 and v==0x649cef8,hex(v))
            d = fee.datum(o,y,v)
        e = details.setdefault(hex(v),dict(binding=d,fields=[]))
        check(e['binding']==d,v)
        e['fields'].append(i)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,A,i)!=v and compare(b,bad,row['relocations'])['relocation_qualified'],i)
    check({hex(v) for v in DIRECT}<=details.keys() and len(details)==12,'targets')
    for i in (0,330,690,len(b)-5):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,row['relocations'])['non_relocation_difference_offsets']==[i],i)
    row['destinations'] = details
    return fee.names(dict(records=[row],parent=parent_row,sha256=own.SHA))


def main():
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    q.frames = uw.load_target()
    def folder(k):
        return ROOT/(ROOT/f'work/l1-fee-{k}16/first.path').read_text().strip()/'release/deps'
    doc = run(folder('date'),7223)
    alt = run(folder('named'),6649)
    r = doc['records'][0]
    other = alt['records'][0]
    check(r['source_hex']==other['source_hex'] and r['unwind']==other['unwind'] and
          r['relocations']==other['relocations'],'two models')
    doc['alternate'] = alt
    prior = json.loads((PREV/'census.json').read_bytes())['records'][3]
    control = prior['bindings'][hex(A)]
    check(prior['target_hex']==doc['parent']['target_hex'] and control['target_hex']==r['target_hex']
          and len(control['source_hex'])//2==1847,'five units')
    r['source_offset'] = 0
    print(own.SHA)
    print(hex(A),hex(r['end']),r['end']-A,r['raw_equal_bytes'],r['non_relocation_bytes'],
          len(r['relocations']),len(r['unwind']['sites'] or []))
    for v in DIRECT:
        d = r['destinations'][hex(v)]['binding']
        print(hex(v),len(d['source_hex'])//2,len(d['target_hex'])//2,d.get('non_relocation_difference_offsets','extent'))
    print('location',r['destinations']['0x649cef8'])
    save('bodies.bin',bytes.fromhex(r['source_hex']))
    save('comparison.json',(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode())


if __name__=='__main__':
    main()
