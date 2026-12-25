"""RE-002 #11389. Follow both collector cleanup edges into the same slice."""
from pathlib import Path
import runpy
import tempfile

here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent/'take-88-rank/replay.py'))
s = runpy.run_path(str(here.parent/'take-88-slice/replay.py'))
e = r['e']
release, panic, unwrap = [s[k] for k in ('release','panic','unwrap')]
resume = ('_Unwind_Resume',4,s['resume'])
collector,dst,src,rows = 0x2eea5d0,0x2ee7920,0x2ee76e0,s['slice_va']


def run(tmp):
    items = r['build'](tmp,4)
    def edge(parent,i):
        rel = parent[2][1][i]
        print(parent[1],rel)
        name = rel['symbol'].removeprefix('.text.')
        choices = [item for item in items if item[1]==name]
        assert choices and all(item[2]==choices[0][2] for item in choices)
        for f,_,(b,_) in choices:
            print(f.name,e['sha'](f.read_bytes()),len(b),e['sha'](b))
        return choices[0]
    select = r['get'](items,'select')
    parent = edge(select,0)
    assert 'from_iter_in_place' in parent[1]
    root = edge(parent,0)
    assert root == edge(parent,1)
    a,b = edge(parent,2),edge(parent,3)
    assert 'InPlaceDstDataSrcBufDrop' in a[1] and 'into_iter' in b[1]
    other = edge(b,0)
    clone = edge(a,0)
    assert other == root and clone[1] != root[1]
    assert clone[2][0] == root[2][0]
    assert [k for k,(x,y) in enumerate(zip(root[2][1],clone[2][1])) if x!=y]==[8]
    twin = edge(clone,8)
    tree,element = edge(root,2),edge(root,8)
    it = edge(element,1)
    first,last = [s['location'](it[0],root[2][1][k]['symbol']) for k in (4,6)]
    assert [it[2][1][k]['symbol'] for k in (4,6)]==[first[0],last[0]]
    child = (clone[1],4,rows)
    guard = [child,release,release,resume]
    check = s['check']
    results = [check(a,dst,guard),check(b,src,[(other[1],4,rows),*guard[1:]]),
               check(root,rows,[release]*2+[(tree[1],4,s['nav']),release,first,unwrap,
                     last,unwrap,(element[1],4,s['row']),resume,panic]),
               check(tree,s['nav'],[release]*2),
               check(element,s['row'],[release,(it[1],4,s['dying'])]),
               check(it,s['dying'],[release]*4+[first,unwrap,last,unwrap])]
    assert twin[1]!=element[1] and twin[2]==element[2]
    assert check(twin,s['row'],[release,(it[1],4,s['dying'])]) == results[4]
    assert check(clone,rows,[release]*2+[(tree[1],4,s['nav']),release,first,unwrap,
                 last,unwrap,(twin[1],4,s['row']),resume,panic]) == results[2]
    for item,va,target in zip((a,b),(dst,src),results):
        wrong = [(item[2][1][0]["symbol"],4,s['row']),*guard[1:]]
        bad = e['place'](va,item[2],wrong)
        assert bad!=target
        print('wrong row destination differences', [k for k in range(len(bad)) if bad[k]!=target[k]])
    raw,rel = parent[2]
    target = s['body'](collector,308)
    print('unplaced parent',raw.hex(),'target',target.hex())
    assert len(raw)==316 and len(rel)==6
    for code in (raw,target):
        ins = list(e['md'].disasm(code,collector))
        assert sum(i.size for i in ins)==len(code)
        for i in ins:
            print(hex(i.address-collector),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    calls = [(i.address-collector,i.op_str) for i in ins if i.mnemonic=='call']
    assert calls[:3]==[(240,hex(rows)),(281,hex(dst)),(289,hex(src))]
    assert [x['offset'] for x in rel]==[241,277,290,298,306,312]
    assert raw[256:263]==bytes.fromhex('bf0800000031f6') and raw[276]==0xe9
    assert target[272]==0xc3
    print('six placed FDEs',sum(map(len,results)),'collector excluded')
    return results


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    assert run(a)==run(b)
