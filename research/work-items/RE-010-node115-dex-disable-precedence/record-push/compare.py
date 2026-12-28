from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

root,elf=map(Path,sys.argv[1:])
data=elf.read_bytes()
def digest(b):
    return sha256(b).hexdigest()
start,end=0x3d16b20,0x3d16b84
target=data[start-4096:end-4096]
def rel32(site):
    return site+4+struct.unpack_from('<i',data,site-4096)[0]
assert rel32(0x3c422f5)==start
slots={int(line.split()[0],16):line.split() for line in (root/'slots').read_text(encoding="utf-8").splitlines()}
assert rel32(0x63f0a52)==0x64ee178 and slots[0x64ee178][4]=='_Unwind_Resume@GCC_3.0'
bindings=[(25,'GOTPCREL','grow_one',0x64e60f0,0x43bbe20),
          (88,'GOTPCREL','_rjem_sdallocx',0x64df4a0,0x635de30),
          (96,'PLT32','_Unwind_Resume',0x63f0a50,None)]
out=dict(target_sha256=digest(data),component='dex-registry',dependency='rust-alloc',
         label='Vec<AssetRecord>::push via append_asset_record',address=hex(start),
         target_size=len(target),target_body_sha256=digest(target),
         rust_sha256=digest(Path('src/dex-registry/src/registry/asset.rs').read_bytes()),
         probe_sha256=digest(Path(__file__).with_name('probe.rs').read_bytes()))
for kind in ['default','jemalloc']:
    raw=(root/'first'/f'{kind}.raw').read_bytes()
    assert raw==(root/'second'/f'{kind}.raw').read_bytes()
    symbol=(root/'first'/f'{kind}.sym').read_text(encoding="utf-8").split()
    assert int(symbol[0],16)==0 and int(symbol[1],16)==len(raw)
    row=dict(source_size=len(raw),source_body_sha256=digest(raw),source_offset=0,
             compiler_hex=raw.hex(),symbol=symbol[-1],builds_equal=True)
    out[kind]=row
    if kind=='default':
        assert len(raw)==103
        row['result']='extent-mismatch'
        continue
    assert len(raw)==len(target)
    dump=(root/'first'/f'{kind}.dump').read_text(encoding="utf-8")
    relocs=re.findall(r'([0-9a-f]+):\s+R_X86_64_(\w+)\s+(\S+)-0x4',dump)
    assert len(relocs)==len(bindings)
    row['relocations']=[]
    placed=bytearray(raw)
    for (off,typ,sym),(pos,expected,name,dest,helper) in zip(relocs,bindings):
        assert (int(off,16),typ)==(pos,expected) and name in sym
        assert rel32(start+pos)==dest
        if helper:
            assert slots[dest][2]=='R_X86_64_RELATIVE' and int(slots[dest][-1],16)==helper
        assert raw[pos:pos+4]==bytes(4)
        struct.pack_into('<i',placed,pos,dest-4-(start+pos))
        row['relocations'].append(dict(offset=pos,width=4,kind=typ,addend=-4,
            symbol=sym,binding=hex(dest),helper=hex(helper) if helper else 'dynamic'))
    assert placed==target
    row.update(raw_equal_bytes=sum(a==b for a,b in zip(raw,target)),result='relocation-qualified',
               placed_equal_bytes=len(placed),placed_sha256=digest(placed))
    for pos in range(len(placed)):
        placed[pos]^=1
        assert placed!=target
        placed[pos]^=1
    row['detected_single_byte_mutations']=len(placed)
    for pos,_,_,dest,_ in bindings:
        wrong=placed.copy()
        struct.pack_into('<i',wrong,pos,dest+8-4-(start+pos))
        assert wrong!=target
    row['wrong_bindings_rejected']=len(bindings)
print(json.dumps(out,indent=2))
