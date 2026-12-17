"""RE-001 #3929. Bind two pair-map monomorphizations to their typed pretty writers."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-user-state'))
import states as st
import callees
from states import check, sha, json, own, uw, LEFT, RIGHT, stable, canonical, extract, compare, dest

OUT = ROOT/'work/l1-user-map'
PAIRS = {0x4610af0:LEFT,0x5061db0:RIGHT}
PARENT = ROOT/'research/work-items/RE-002-i3929-json-collect-seq-p10'


def save(name,buf):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(buf)
    check(buf==(HERE/name).read_bytes(),name)
    print(name,sha(buf))


def compare_map(a,entry,defs,writer):
    obj,fn,path = entry
    b,rel = extract(obj,fn)
    old = baseline[a]
    check(old['end']==st.ends[a]==a+len(b) and sha(b)==old['source_body_sha256'],'prior candidate')
    t = st.read(a,len(b))
    check(sha(t)==old['target_body_sha256'],'target')
    x = compare(b,t,rel)
    check(x['relocation_qualified'] and x['non_relocation_bytes']==1790,'map')
    frame = uw.Object(path.read_bytes()).frame(fn['st_shndx'],0)
    want = st.frames.frame(a)
    check(not uw.differences(frame,want) and frame['sites']==want['sites'],'unwind')
    calls = {}
    for r,m,p in zip(rel,old['relocations'],old['operands'],strict=True):
        i = r['offset']
        v = dest(t,a,i)
        check(i==m['offset']==p['offset'] and r['type']==m['kind'] and
              r['width']==m['width']==4 and r['addend']==m['addend']==-4 and
              v==int(p['address'],16),'operand')
        if i==1006:
            check(r['symbol']==writer.name and v==PAIRS[a] and t[i-1]==0xe8,'pair')
            bad = bytearray(t)
            other = RIGHT if v==LEFT else LEFT
            bad[i:i+4] = (other-a-i-4).to_bytes(4,'little',signed=True)
            check(compare(b,bad,rel)['relocation_qualified'] and dest(bad,a,i)==other and
                  dest(bad,a,i)!=PAIRS[a],'wrong twin')
        if i in (342,821):
            (_,y), = [(q,y) for q,y in st.refs(obj,st.section(obj,fn)) if q['r_offset']==i]
            o,s = st.resolve(obj,y,defs)
            if s['st_info']['type']=='STT_SECTION':
                s, = [z for z in st.symbols(o).iter_symbols() if z['st_shndx']==s['st_shndx']
                      and z['st_info']['type']=='STT_FUNC' and z['st_size']]
            code,rs = extract(o,s)
            size = st.ends[v]-v
            d = dict(target=hex(v),end=hex(st.ends[v]),symbol=stable(s.name),source_hex=code.hex(),
                     relocations=canonical(rs),target_sha256=sha(st.read(v,size)))
            d['comparison'] = compare(code,st.read(v,size),rs) if size==len(code) else 'extent'
            calls[i] = d
    check(len(calls)==2 and len(rel)==24,'map calls')
    return dict(start=a,end=st.ends[a],writer=hex(PAIRS[a]),symbol=stable(fn.name),source_hex=b.hex(),
                target_hex=t.hex(),relocations=canonical(rel),helpers=calls,**x)


def run(folder):
    entry,defs = st.find(folder)
    writers = [st.body(a,entry,defs) for a in PAIRS.values()]
    check([w['source_hex'] for w in writers]==[r['source_hex'] for r in original['records']],'writer')
    entries = [row for k,group in defs.items() if 'collect_seq' in k for row in group
               if row[1]['st_size']==1886 and any(r['offset']==1006 and r['symbol']==entry[1].name
                   for r in extract(*row[:2])[1])]
    map_entry, = entries
    maps = [compare_map(a,map_entry,defs,entry[1]) for a in PAIRS]
    table,helpers = callees.audit(folder,st.im,writers)
    for h in helpers.values():
        for r in h['relocations']:
            if r['symbol'].startswith('anon.'):
                r['symbol']='anon'
    return dict(sha256=own.SHA,maps=maps,writers=writers,helpers=helpers),table


if __name__=='__main__':
    st.im = own.Image(own.TARGET.read_bytes())
    original = json.loads((st.HERE/'comparison.json').read_bytes())
    prior = json.loads((PARENT/'comparison.json').read_bytes())
    check(sha(st.im.data)==own.SHA==original['sha256']==prior['target_sha256'],'digest')
    baseline = {r['start']:r for r in prior['records'] if r['start'] in PAIRS}
    st.ends = {r['start']:r['end'] for r in own.fde_extents(st.im.data)[1] if r['section']=='.text'}
    st.frames = uw.load_target()
    first,second = [ROOT/(OUT/(n+'.path')).read_text().strip()/'build/release/deps' for n in ('first','second')]
    doc,table = run(first)
    check((doc,table)==run(second),'repeat')
    print(own.SHA)
    for m in doc['maps']:
        print(hex(m['start']),m['writer'],m['raw_equal_bytes'],m['non_relocation_bytes'])
        for i,h in m['helpers'].items():
            c = h['comparison']
            print(i,h['target'],int(h['end'],16)-int(h['target'],16),len(h['source_hex'])//2,
                  c if c=='extent' else c['relocation_qualified'])
    save('joint.json',(json.dumps(doc,sort_keys=True)+'\n').encode())
    save('helpers.tsv', ('\n'.join(table)+'\n').encode())
