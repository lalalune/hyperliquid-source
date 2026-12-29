"""Resolve only the standalone module's five emitted memcmp GOT references."""
from pathlib import Path
from subprocess import check_output
import json, re, struct, hashlib
sha=lambda b:hashlib.sha256(b).hexdigest()
obj='work/users.o'
start,end,slot=0x57f8ff0,0x57f91cd,0x64dfb50
elf='artifacts/node/115/hl-node'
blob=Path(elf).read_bytes()
assert sha(blob)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
target=blob[start-4096:end-4096]
assert sha(target)=='29063d7dccd444dcd0fabcf52b9a436fe4743ad570d728c354ca560c6ea884ac'
assert re.search(r'00000000064dfb50 .*GLOB_DAT .* memcmp@GLIBC_2.2.5 ',check_output(['readelf','-Wr',elf],text=True))
name,=[line.split()[-1] for line in check_output(['readelf','-Ws',obj],text=True).splitlines()
       if 'FUNC' in line and 'users6locate' in line and int(line.split()[2])==end-start]
sec='.text.'+name
check_output(['objcopy','-O','binary','-j',sec,obj,'work/users.body'])
body=Path('work/users.body').read_bytes()
assert len(body)==end-start
rel=check_output(['objdump','-r','-j',sec,obj],text=True)
print(rel)
linked=bytearray(body)
records=[]
for line in rel.splitlines():
    if 'R_X86' not in line: continue
    off,kind,symbol=line.split()
    offset=int(off,16)
    assert kind=='R_X86_64_GOTPCREL' and symbol=='memcmp-0x0000000000000004'
    assert body[offset-2:offset+4]==bytes.fromhex('ff1500000000')
    displacement=slot-(start+offset+4)
    struct.pack_into('<i',linked,offset,displacement)
    records.append(dict(offset=offset,type=kind,symbol='memcmp',slot=slot,addend=-4,displacement=displacement))
assert len(records)==5 and linked==target and body!=target
for offset in [0]+[r['offset'] for r in records]:
    mutant=linked.copy()
    mutant[offset]^=1
    assert mutant!=target
print('six single-bit controls rejected')
Path('work/rebuilt.hex').write_text(body.hex()+'\n', encoding="utf-8")
data=dict(start=start,end=end,source_offset=0,source_body_sha256=sha(body),
          target_body_sha256=sha(target),relocations=records,raw_equal_bytes=sum(a==b for a,b in zip(body,target)),resolved_equal_bytes=len(body))
print(data)
Path('work/users.json').write_text(json.dumps(data,indent=2)+'\n', encoding="utf-8")
