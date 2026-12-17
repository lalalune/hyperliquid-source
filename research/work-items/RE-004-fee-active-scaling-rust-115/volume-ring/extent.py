"""Whole compiler extents for the shared signed lookup. MIT."""
from pathlib import Path
import subprocess,sys,tempfile,hashlib,json
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from elfview import View
def sha(data):
    return hashlib.sha256(data).hexdigest()
v=View('artifacts/node/115/hl-node')
assert sha(v.b)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
lo,hi=v.fde(0x4551c20)
assert lo==0x4551c20
t=v.read(lo,hi-lo)
src=Path('src/node115-fee-active-scaling/lib.rs').read_text()
flags=['rustc','--edition=2021','--crate-name=node115_fee_active_scaling','--crate-type=lib','-O','--emit=obj']
with tempfile.TemporaryDirectory(dir='work') as tmp:
    path=Path(tmp)/'lib.rs'
    obj=path.with_suffix('.o')
    for mode in ['key','cmp']:
        code=src if mode=='cmp' else src.replace('binary_search_by(|row| row.key.cmp(key))','binary_search_by_key(key, |row| row.key)')
        path.write_text(code)
        builds=[]
        for _ in range(2):
            subprocess.run(flags+[path,'-o',obj],check=True)
            w=View(obj)
            section,=[s for s in w.sections if s.startswith('.text.') and 'volume_search' in s]
            _,off,n=w.sections[section]
            assert '.rela'+section not in w.sections
            builds.append(w.b[off:off+n])
            w.b.close()
            w.file.close()
        b=builds[0]
        assert builds[1]==b and b!=t
        diff=[i for i in range(n) if b[i]!=t[i]] if n==len(t) else None
        print(json.dumps(dict(label='volume_search',variant=mode,dependency='alloc::collections::VecDeque with fee row comparator',
            target_sha256=sha(v.b),va=hex(lo),target_size=len(t),target_body_sha256=sha(t),
            flags=flags,source_sha256=sha(path.read_bytes()),body_size=n,section=section,offset=0,
            compiler_hex=b.hex(),raw_equal=b==t,difference_offsets=diff,builds=2)))
