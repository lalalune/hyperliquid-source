"""RE-002 #11389. Bind both address-filter landing paths to its Output model."""
from pathlib import Path
import csv
import json
import runpy
import tempfile

here = Path(__file__).resolve().parent
p = here.parent
r = runpy.run_path(str(p/'take-88-rank/replay.py'))
s = runpy.run_path(str(p/'take-88-slice/replay.py'))
e = s['e']
release, panic, unwrap = [s[k] for k in ('release','panic','unwrap')]
resume = ('_Unwind_Resume',4,s['resume'])
prior = p.parent/'RE-012-info-address-filter-115'
rows = (prior/'rows.rs').read_text()
print('MIT input',e['sha'](rows.encode()))
# Retain the actual hybrid map and Output. No index, foreign conversion or fabricated stub.
src = r['source'].split('#[repr(C)]')[0].replace('[u64;3]','[f64;3]')
src = src.replace('type Head = Result<VecDeque<[u64;4]>,Map>;','type Head = L1Map<u64,[f64;3]>;')
src += rows[rows.index('mod l1map'):rows.index('pub type Map')]
src += rows[rows.index('#[repr(C)]\npub struct Output'):rows.index('pub struct Context')]
src += r['rank'][r['rank'].index('#[no_mangle]'):r['rank'].index('#[cfg(test)]')].replace('Rank(x.2)','Rank(x.1[1])')
src = src.replace('Row>', 'Output>').replace('[Row]', '[Output]')
caller, vec = 0x2ee5e70, 0x2ee9260
frames = {int(x['start_va'],16):x for x in csv.DictReader(
    Path('work/index/node-115-fde.tsv').read_text().splitlines(),delimiter='\t')}


def sites(va):
    pos = int(frames[va]['lsda_va'],16)
    raw = s['elf'][pos:pos+64]
    k = 3 if raw[:2]==b'\xff\x9b' else 2
    assert raw[k]==1
    data = raw[:k+2+raw[k+1]]
    it = iter(data[k+2:])
    def read(b):
        return b if b<128 else b-128+128*read(next(it))
    table = [(read(b),read(next(it)),read(next(it)),read(next(it))) for b in it]
    print(hex(pos),data.hex(),table)
    return table


def trace():
    rec = json.loads((prior/'census.json').read_bytes())['records'][0]
    code = s['body'](caller,1518)
    assert rec['start']==caller and bytes.fromhex(rec['placed'])==code
    ins = {i.address:i for i in e['md'].disasm(code,caller)}
    assert sum(i.size for i in ins.values())==len(code)
    outer = {i.address:i for i in e['md'].disasm(s['body'](0x2f10640,1127),0x2f10640)}
    for va,dest in [(0x2f1092b,caller),(0x2f10a3e,r['small'])]:
        i = outer[va]
        print(hex(va),i.bytes.hex(),i.mnemonic,i.op_str)
        assert i.mnemonic=='call' and i.op_str==hex(dest)
    ranges = sites(caller)
    for a,i in ins.items():
        if a>=0x2ee6331 or a in (0x2ee5fc9,0x2ee601b):
            print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    for a,pad in [(0x2ee6352,0x2ee641b),(0x2ee6413,0x2ee6430)]:
        match, = [(caller+t,act) for b,n,t,act in ranges if b<=a-caller<b+n]
        print('failure',hex(a),hex(match[0]))
        assert match==(pad,0)
    assert [ins[a].op_str for a in (0x2ee633d,0x2ee6342,0x2ee6347,0x2ee6366)]==[
        'edx, 1','ecx, 8','r8d, 0x58','rax, rsi, 0x58']
    assert ins[0x2ee6428].op_str=='0x2ee6444' and ins[0x2ee643d].op_str=='0x2ee644e'
    for a,dest in [(0x2ee6423,s['row']),(0x2ee6438,s['row']),(0x2ee6449,vec)]:
        rel, = [x for x in rec['relocations'] if caller+x['offset']==a+1]
        print(rel)
        assert 'Output' in rel['symbol'] and int(rel['dest'],16)==dest
        assert ins[a].mnemonic=='call' and ins[a].op_str==hex(dest)
        assert any(b<=a-caller<b+n and caller+t in (0x2ee642a,0x2ee6456) and act==1
                   for b,n,t,act in ranges)
    assert sites(vec)==[(16,8,58,0),(24,68,0,0)]


def run(tmp):
    items = r['build'](tmp,4,src)
    _,_,(code,rel) = r['get'](items,'select')
    _,name,pair = r['get'](items,'insertion_sort_shift_left')
    print(code.hex(),rel)
    assert rel[1]['symbol']==name and not pair[1]
    e['measure'](s['body'],r['small'],pair,pair[0])
    _,name,pair = r['get'](items,'median3_rec')
    assert len(pair[0])==231 and not pair[1]
    print('pivot candidate',len(pair[0]),pair[0].hex(),pair[1])
    def edge(x,k):
        rel = x[2][1][k]
        print(rel)
        child, = [y for y in items if y[1]==rel['symbol'].removeprefix('.text.')]
        return child
    choices = sorted([x for x in items if '53drop_in_place' in x[1] and 'Output' in x[1]])
    other, owner = choices
    assert owner[1]==other[1] and owner[2][1]==other[2][1]
    root = edge(owner,0)
    tree,row = edge(root,2),edge(root,8)
    it = edge(row,1)
    for f,name,(body,_) in [other,owner,root,tree,row,it]:
        print(f.name,e['sha'](f.read_bytes()),name,len(body),e['sha'](body))
    a,b = [s['location'](it[0],root[2][1][k]['symbol']) for k in (4,6)]
    assert [it[2][1][k]['symbol'] for k in (4,6)]==[a[0],b[0]]
    bindings = [(root[1],4,s['slice_va']),release,release,resume]
    check = s['check']
    v = check(owner,vec,bindings)
    bad = e['place'](vec,other[2],bindings)
    diff = [i for i in range(len(v)) if v[i]!=bad[i]]
    print('alternative',bad.hex(),diff)
    assert diff==[7,26,60,63,86]
    table = s['section'](owner[0],'.gcc_except_table.'+owner[1])
    pos = int(frames[vec]['lsda_va'],16)
    print(hex(pos),table.hex())
    assert len(table)==12 and table==s['elf'][pos:pos+12]
    assert table!=s['elf'][pos+1:pos+13]
    return [v,check(root,s['slice_va'],[release]*2+[(tree[1],4,s['nav']),release,
            a,unwrap,b,unwrap,(row[1],4,s['row']),resume,panic]),
            check(tree,s['nav'],[release]*2),
            check(row,s['row'],[release,(it[1],4,s['dying'])]),
            check(it,s['dying'],[release]*4+[a,unwrap,b,unwrap])]


trace()
with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    result = run(a)
    assert result==run(b)
    print('placed',sum(map(len,result)))


def layouts(tmp):
    import subprocess
    # Only execute this new local test with the standard allocator.
    probe = 'use std::collections::{BTreeMap,VecDeque};\n' + src[src.index('type Prefix ='):] + """
#[test]
fn layout() {
    let stride = if cfg!(wide) { 96 } else { 88 };
    assert_eq!(std::mem::size_of::<Output>(), stride);
    assert_eq!(std::mem::size_of::<Option<Output>>(), stride);
    assert_eq!(std::mem::align_of::<Output>(), 8);
    assert_eq!(std::mem::offset_of!(Output, 1) + std::mem::size_of::<f64>(), 40);
    assert_eq!(std::mem::size_of::<(u64,[f64;3])>(), 32);
    for len in [0,1,3,4,5,20,21,64] {
        for limit in [0,1,len,len+1] {
            let input = (0..len).map(|i| {
                let pair = (i as u64, [-(i as f64),i as f64,0.0]);
                let head = if i%2==0 { L1Map::Ring(VecDeque::from([pair])) }
                           else { L1Map::Tree(BTreeMap::from([pair])) };
                Output(head, pair.1, pair.0, [i as u8;20], #[cfg(wide)] 0)
            }).collect();
            let got = select(input, limit);
            assert_eq!(got.len(), len.min(limit));
            for (row,i) in got.iter().zip((0..len).rev()) {
                assert_eq!(row.3, [i as u8;20]);
                assert_eq!(row.2, i as u64);
                assert_eq!(row.0.iter().next(), Some((&row.2,&row.1)));
            }
        }
    }
}
"""
    Path(tmp,'layout.rs').write_text(probe)
    for flags in ('','--cfg wide'):
        cmd = 'rustc +1.95.0 -O -Coverflow-checks=yes --test layout.rs '+flags
        print(cmd,e['sha'](probe.encode()))
        subprocess.run(cmd.split(),cwd=tmp,check=True)
        output = subprocess.check_output(['./layout','--nocapture'],cwd=tmp,text=True)
        assert 'test layout ... ok' in output
        print('test layout ... ok',32,'cases',96 if flags else 88,'bytes')
    wide = r['build'](tmp,4,src.replace('#[cfg(wide)] u64','u64'))
    candidates = [x for x in wide if '53drop_in_place' in x[1] and 'Output' in x[1]]
    assert candidates
    for f,n,(b,rels) in candidates:
        changed = {k for x in rels for k in range(x['offset'],x['offset']+4)}
        diff = [k for k,(a,c) in enumerate(zip(b,result[0])) if a!=c and k not in changed]
        print('wide',f.name,n,len(b),b.hex(),diff)
        assert len(b)!=92 or diff


with tempfile.TemporaryDirectory() as tmp:
    layouts(tmp)


def pivot(tmp):
    items = r['build'](tmp,8,src)
    item = r['get'](items,'median3_rec')
    return s['check'](item,r['pivot'],[(item[1],4,r['pivot'])]*3)


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    assert pivot(a)==pivot(b)
with tempfile.TemporaryDirectory() as tmp:
    items = r['build'](tmp,4,src.replace('Rank(x.1[1])','Rank(x.1[0])'))
    _,_,(bad,rel) = r['get'](items,'insertion_sort_shift_left')
    good = s['body'](r['small'],365)
    print('first double control',bad.hex(),rel)
    assert not rel and len(bad)==349 and len(good)==365
