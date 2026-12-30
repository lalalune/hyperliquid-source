import hashlib,json,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
b=Path("artifacts/node/115/hl-node")
digest=lambda data: hashlib.sha256(data).hexdigest()
windows=json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["windows"]
decoder=Cs(CS_ARCH_X86,CS_MODE_64)
fde=Path(sys.argv[1]).read_text(encoding="utf-8")
for start in [0x3903700,0x35b8800,0x359e880,0x35255d0,0x352f500,0x352fcb0,0x34af540]:
    x=next(x for x in windows if x['target']=='node115' and x['start']==start and x['dependency']=='rust-alloc')
    end=x['end']
    assert f'pc={start:016x}..{end:016x}' in fde
    with b.open('rb') as f:
        f.seek(start-4096)
        target=f.read(end-start)
    s=x['source']
    with open(s['path'],'rb') as f:
        f.seek(s['offset'])
        source=f.read(end-start)
    assert len(source)==len(target)==end-start
    assert digest(source)==s['body_sha256'] and digest(target)==x['target_body_sha256']
    diff=[i for i,(a,z) in enumerate(zip(source,target)) if a!=z]
    calls=[(hex(i.address),i.op_str) for i in decoder.disasm(target,start) if i.mnemonic=='call']
    if start==0x35b8800:
        assert diff and set(diff)<=set(range(298,302))|set(range(638,642))
        assert calls==[('0x35b8929','0x359e880'),('0x35b8a7d','0x359e880')]
    else:
        assert not diff
    print(json.dumps(dict(id=x['id'],start=hex(start),size=end-start,target=digest(target),source=digest(source),raw_diff=diff,calls=calls)))
