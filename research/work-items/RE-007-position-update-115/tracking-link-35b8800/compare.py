"""Place only the two compiler PLT32 records, using the leaf's registered VA."""
from pathlib import Path
from subprocess import check_output
import json, hashlib, struct, sys, re

out = Path(sys.argv[1])
sha = lambda data: hashlib.sha256(data).hexdigest()
base = 0x35b8800
leaf = 0x359e880
binary = Path('artifacts/node/115/hl-node')
windows = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))['windows']
def registered(va):
    w = next(w for w in windows if w['start']==va and w.get('dependency')=='rust-alloc')
    s = w['source']
    with open(s['path'],'rb') as f:
        f.seek(s['offset'])
        data = f.read(w['end']-va)
    assert sha(data)==s['body_sha256']
    return data

def target(va,n):
    with binary.open('rb') as f:
        f.seek(va-4096)
        return f.read(n)

def section(obj,name):
    path = out/'body'
    check_output(['objcopy','--dump-section',name+'='+str(path),obj,out/'temp.o'])
    return path.read_bytes()

def records(block):
    return [(int(o,16),kind,name) for o,kind,name in
            re.findall(r'^(\w+)\s+(R_X86_64_\w+)\s+(\S+)-0x0000000000000004$',block,re.M)]

previous = registered(base)
callee = registered(leaf)
assert callee == target(leaf,647)
matches = []
for obj in sorted(out.glob('remove.*remove*rcgu.o')):
    rel = dict(re.findall(r'RELOCATION RECORDS FOR \[(.*?)\]:\n(.*?)\n\n',
                          check_output(['objdump','-r',obj],text=True),re.S))
    for name,block in rel.items():
        if 'remove_kv_tracking' not in name:
            continue
        raw = section(obj,name)
        calls = records(block)
        dest = calls[0][2]
        assert 'remove_leaf_kv' in dest
        body = section(obj,dest)
        print(name[-35:],len(raw),dest[-32:],len(body))
        if len(body)!=647:
            continue
        assert raw==previous and len(raw)==803
        assert calls==[(o,'R_X86_64_PLT32',dest) for o in (298,638)]
        offsets = [o for o,_,_ in records(rel[dest])]
        assert offsets==[97,428,445,465,515,625,632,643]
        assert [i for i,(a,b) in enumerate(zip(body,callee)) if a!=b]==[
            i for off in offsets for i in range(off,off+4)]
        print(block,rel[dest])
        code = bytearray(raw)
        for offset,_,_ in calls:
            assert code[offset-1:offset+4]==bytes.fromhex('e800000000')
            struct.pack_into('<i',code,offset,leaf-4-(base+offset))
        matches.append((name,code,raw,sha(body)))
assert len(matches)==1
name,code,raw,leaf_hash = matches[0]
expected = target(base,len(code))
assert code==expected
assert target(0x39037b2,5)==b'\xe8'+struct.pack('<i',base-0x39037b7)
for pos in [0,298,638,802]:
    bad = code.copy()
    bad[pos] ^= 1
    assert bad!=expected
    print('rejected bit flip',pos)
(out/'placed.hex').write_text(code.hex()+'\n', encoding="utf-8")
result = dict(target_sha256=sha(binary.read_bytes()),dependency='rust-alloc',
    id='node115-w4-thinlto-rust-alloc-35b8800',label='BTree position remove_kv_tracking',
    symbol=name,start=base,end=base+len(code),size=len(code),offset=0,
    source='placed.hex',encoding='hex',source_sha256=sha(code),raw_equal=True,
    target_body_sha256=sha(expected),unlinked_sha256=sha(raw),
    before_diff=[i for i in range(len(raw)) if raw[i]!=expected[i]],after_diff=[],
    callee=leaf,callee_unlinked_sha256=leaf_hash,callee_registered_sha256=sha(callee),
    plt32_offsets=[298,638],addend=-4)
print(json.dumps(result))
(out/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
