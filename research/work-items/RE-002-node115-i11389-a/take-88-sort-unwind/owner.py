"""RE-002 #11389. Trace the pre-Take sort cleanup into the row88 graph."""
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent/'take-88-slice/replay.py'))
e = r['e']
caller,owner = 0x2f10640,0x2f12b90
release,panic,unwrap = [r[k] for k in ('release','panic','unwrap')]
resume = ('_Unwind_Resume',4,r['resume'])


def sites(at,n):
    raw = r['elf'][at:at+n]
    print(hex(at),raw.hex())
    j = 3 if raw[:2] == b'\xff\x9b' else 2
    assert raw[j] == 1
    it = iter(raw[j+2:j+2+raw[j+1]])
    def u(b):
        return b if b<128 else b-128+128*u(next(it))
    rows = [(u(b),u(next(it)),u(next(it)),u(next(it))) for b in it]
    print(rows)
    return rows


def trace():
    index = Path('work/index/node-115-fde.tsv')
    assert r['sha'](index.read_bytes()) == 'bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'
    assert sites(0x28fe98,12) == [(16,8,58,0),(24,68,0,0)]
    ranges = sites(0x2918e8,44)
    assert ranges == [(0,891,0,0),(891,15,1070,0),(1032,33,1100,0),
                      (1065,38,0,0),(1103,10,1121,1),(1113,14,0,0)]
    assert sites(0x291914,12) == [(16,8,58,0),(24,68,0,0)]
    ins = {i.address:i for i in e['md'].disasm(r['body'](caller,1127),caller)}
    assert sum(i.size for i in ins.values()) == 1127
    for va,i in ins.items():
        if va >= 0x2f1091e:
            print(hex(va),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    for start,n,pad,_ in ranges:
        calls = [i for va,i in ins.items() if start<=va-caller<start+n and i.mnemonic=='call']
        if pad:
            assert caller+pad in ins
            print('calls',list(map(hex,[i.address for i in calls])),'landing',hex(caller+pad))
            if pad==1100:
                assert [i.address for i in calls] == [0x2f10a50,0x2f10a63]
    for va,dest in [(0x2f10a94,owner),(0x2f109c5,0x2eea5d0),(0x2f10a3e,0x2eda1b0)]:
        assert ins[va].mnemonic=='call' and ins[va].operands[0].imm==dest
    assert ins[0x2f1091e].op_str == ins[0x2f10a8f].op_str == 'rdi, [rsp + 0x48]'
    slot = 0x2f10a69+ins[0x2f10a63].disp
    line, = [s for s in r['lines'] if 'R_X86_64_RELATIVE' in s and int(s.split()[0],16)==slot]
    print('large sort',line)
    assert int(line.split()[-1],16) == 0x2eeeee0
    scratch = list(e['md'].disasm(r['body'](0x2eeeee0,286),0x2eeeee0))
    for i in scratch:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    call, = [i for i in scratch if i.address==0x2eeefeb]
    assert call.mnemonic=='call' and call.operands[0].imm==0x2eee4a0


def run(tmp):
    source = b''.join((here.parent/p).read_bytes() for p in
                      ('take-88-guards/take.rs','take-88-slice/owners.rs'))
    Path(tmp,'j.rs').write_bytes(source)
    cmd = 'rustc +1.95.0 -O -Coverflow-checks=yes -Ccodegen-units=5 --crate-type=lib --emit=obj j.rs'
    print(cmd,r['sha'](source))
    subprocess.run(cmd.split(),cwd=tmp,check=True)
    objects = list(e['build'](Path(tmp),''))
    vec, = [x for x in objects if '259drop_in_place' in x[1]]
    def follow(item,k):
        name = item[2][1][k]['symbol'].removeprefix('.text.')
        child, = [x for x in objects if x[1]==name]
        return child
    root = follow(vec,0)
    tree,row = follow(root,2),follow(root,8)
    it = follow(row,1)
    for f,s,(code,_) in (vec,root,tree,row,it):
        print(f.name,r['sha'](f.read_bytes()),s,len(code),r['sha'](code))
    headers = r['read'](vec[0],'-WS').splitlines()
    def unique(prefix):
        sec, = [x.split(']')[1].split()[0] for x in headers if '] '+prefix in x and
                (prefix+vec[1]).startswith(x.split(']')[1].split()[0])]
        return sec
    text = unique('.text.')
    assert r['section'](vec[0],text) == vec[2][0]
    sec = unique('.gcc_except_table.')
    entries = r['read'](vec[0],'-Wr').split("'.rela.eh_frame'")[1].splitlines()
    j, = [i for i,x in enumerate(entries) if x.endswith(' '+text+' + 0')]
    assert entries[j+1].endswith(' '+sec+' + 0')
    print(entries[j],entries[j+1])
    assert all('R_X86_64_PC32' in x for x in entries[j:j+2])
    table = r['section'](vec[0],sec)
    print('vector LSDA',table.hex())
    assert table == r['elf'][0x291914:0x291920]
    for k in range(len(table)):
        bad = bytearray(table)
        bad[k] ^= 1
        assert bad != r['elf'][0x291914:0x291920]
    spots = [r['location'](it[0],root[2][1][k]['symbol']) for k in (4,6)]
    assert [it[2][1][k]['symbol'] for k in (4,6)] == [s[0] for s in spots]
    a,b = spots
    binds = [(root[1],4,r['slice_va']),release,release,resume]
    v = r['check'](vec,owner,binds)
    assert table == r['elf'][0x28fe98:0x28fea4]
    scratch = e['place'](0x2eee4a0,vec[2],binds)
    other = r['body'](0x2eee4a0,92)
    diff = [k for k in range(92) if scratch[k] != other[k]]
    print('scratch negative',scratch.hex(),other.hex(),diff)
    assert len(diff) == 5
    assert v != scratch
    wrong = [(root[1],4,r['row']),*binds[1:]]
    assert e['place'](owner,vec[2],wrong) != v
    x = r['check'](root,r['slice_va'],[release]*2+[(tree[1],4,r['nav']),release,
                   a,unwrap,b,unwrap,(row[1],4,r['row']),resume,panic])
    y = r['check'](tree,r['nav'],[release]*2)
    z = r['check'](row,r['row'],[release,(it[1],4,r['dying'])])
    w = r['check'](it,r['dying'],[release]*4+[a,unwrap,b,unwrap])
    return v,x,y,z,w


trace()
with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    result = run(a)
    assert result == run(b)
    print('placed',sum(map(len,result)))
