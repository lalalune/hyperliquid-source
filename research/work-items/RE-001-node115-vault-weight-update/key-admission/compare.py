"""Compare whole predicate bodies using compiler relocations and aligned pool values."""
import hashlib, json, re, subprocess as sp, tempfile
from pathlib import Path
import vault_move_115 as m

def sha(data):
    return hashlib.sha256(data).hexdigest()

target = Path("artifacts/node/115/hl-node").read_bytes()
if not (__debug__ and sha(target) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
image = m.Image(target)
src = Path("src/node115-vault-weight-update/lib.rs")
fdes = m.fde_extents.eh_frame_records(target,image.secs)[1]
def build(tmp):
    obj = Path(tmp)/'lib.o'
    sp.run(['rustc','--edition=2021','--crate-type=lib','--crate-name','weights','-O','--emit=obj',src,'-o',obj],check=True)
    def dump(opt):
        return sp.check_output(['objdump',opt,obj], text=True)
    def section(name):
        dest = Path(tmp)/'part'
        sp.run(['objcopy','-O','binary','-j',name,obj,dest],check=True)
        return dest.read_bytes()
    symbols = {line.split()[-1]:int(line.split()[0],16) for line in dump('-t').splitlines()
               if '.rodata.cst16' in line and '.LCPI' in line}
    pool = section('.rodata.cst16')
    results=[]
    for name,start,slot,caller in [('allows_negative',0x421a3c0,0x64e6a80,0x44aeba3),
                                  ('reserve_exempt',0x421a520,0x64e5ae8,0x44aec94)]:
        ins = image.code(caller,6)
        if not (ins[:2]==b'\xff\x15' and caller+6+int.from_bytes(ins[2:],'little',signed=True)==slot):
            raise AssertionError()
        if not (image.word(slot)==start):
            raise AssertionError()
        end, = [f['end'] for f in fdes if f['start']==start]
        expected=image.code(start,end-start)
        block, = [b.strip() for b in dump('-r').split('\n\n') if name in b.strip().split('\n')[0] and '.text.' in b.strip().split('\n')[0]]
        label=block.split('[')[1].split(']')[0]
        raw=section(label)
        if not (len(raw)==len(expected)==347):
            raise AssertionError()
        placed=bytearray(raw)
        relocs=[]
        for line in block.splitlines()[2:]:
            offset,kind,expr=line.split()
            off=int(offset,16)
            sym,add=expr.split('-')
            if not (kind=='R_X86_64_PC32' and int(add,16)==4 and raw[off:off+4]==bytes(4)):
                raise AssertionError()
            pos=symbols[sym]
            value=pool[pos:pos+16]
            if not (len(value)==16):
                raise AssertionError()
            # First aligned equal constant in the #115 read-only section.
            va=target.find(value,0x430400,0xb9ea40)
            while va>=0 and va%16:
                va=target.find(value,va+1,0xb9ea40)
            if not (va>0 and image.read(va,16)==value):
                raise AssertionError()
            placed[off:off+4]=(va-4-(start+off)).to_bytes(4,'little',signed=True)
            relocs.append(dict(offset=off,kind=kind,symbol=sym,addend=-4,va=hex(va),data=value.hex()))
        if not (len(relocs)==16):
            raise AssertionError()
        if not (placed==expected):
            raise AssertionError((name,[(i,x,y) for i,(x,y) in enumerate(zip(placed,expected)) if x!=y][:10]))
        # Test every byte of code and every relocated data vector.
        for i in range(len(placed)):
            corrupt=placed.copy()
            corrupt[i]^=1
            if not (corrupt!=expected):
                raise AssertionError()
        for r in relocs:
            corrupt=bytearray.fromhex(r['data'])
            corrupt[-1]^=1
            if not (corrupt!=image.read(int(r['va'],16),16)):
                raise AssertionError()
        results.append(dict(label=name,component='vaults',dependency=None,target_sha256=sha(target),
            source=str(src),source_sha256=sha(src.read_bytes()),start=hex(start),size=len(raw),
            caller=hex(caller),slot=hex(slot),target_body_sha256=sha(expected),compiler_hex=raw.hex(),
            placed_hex=placed.hex(),raw_equal_bytes=sum(x==y for x,y in zip(raw,expected)),
            placed_equal_bytes=len(placed),relocations=relocs,code_controls=len(raw),pool_controls=len(relocs)))
    return results

with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    results=build(a)
    if not (results==build(b)):
        raise AssertionError()
    print(json.dumps(results,indent=2))
