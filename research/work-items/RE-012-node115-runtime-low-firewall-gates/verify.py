"""Static firewall control-flow audit; execute only the independent scalar model."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from bole_rate115 import load_image, SHA256
from byte_progress import require
START, END = 0x4d56d10, 0x4d571fe
CHECKS = {
    0x4d56d2e:'418b475085c07526',
    0x4d56d36:'410fb6474883f812776dbf060005000fa3c77363',
    0x4d56da3:'410fb6474883f8127693',
    0x4d57084:'48837c241000750f4883bc2410010000060f86cf000000',
    0x4d570b4:'84c00f84ae000000',
}
REFS = {
    0x4d56d27:('4c8b3d',0x64e0918,0x64f06c0),
    0x4d56d95:('ff15',0x64df9f0,0x5c87d50),
    0x4d570a0:('ff15',0x64e0990,0x1629690),
    0x4d570ae:('ff15',0x64e0008,0x154ce40),
    0x4d57164:('ff15',0x64e0b18,0x150b310),
}
def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read(im,a,n):
    p=im.offset(a);return im.blob[p:p+n]
def audit(im, edits=None):
    edits=edits or {}
    def data(a,n): return bytes(edits.get(a+i,b) for i,b in enumerate(read(im,a,n)))
    require(im.exact_fde(START)==(START,END), 'FDE')
    require(START < 0x4fac710, 'partition')
    for a,h in CHECKS.items(): require(data(a,len(bytes.fromhex(h))).hex()==h,'branch or field')
    for a,(op,slot,dst) in REFS.items():
        code=bytes.fromhex(op); b=data(a,len(code)+4)
        require(b[:len(code)]==code,'reference kind')
        require(a+len(b)+struct.unpack('<i',b[len(code):])[0]==slot,'reference slot')
        require(im.relative()[slot]==dst,'reference destination')
    # The diagnostic format names identify asymmetric differences; count order
    # remains deliberately unnamed until the generic helper is recovered.
    literal=b'abci_minus_firewall: '
    require(data(0x439ecb,len(literal))==literal,'diagnostic label')
    return {'start':START,'end':END,'body_sha256':hashlib.sha256(read(im,START,END-START)).hexdigest(),
            'checks':CHECKS,'references':REFS}
def vectors(im):
    mask=struct.unpack('<I',read(im,0x4d56d41,4))[0]
    bound=read(im,0x4d56d3d,1)[0]
    threshold=read(im,0x4d57094,1)[0]
    out=bytearray()
    for mode in range(256):
        for a in (0,1,6,7,2**64-1):
            for b in (0,1,6,7,2**64-1):
                for pred in (False,True):
                    out.append(0 if mode<=bound and mask & (1<<mode) else
                               1 if a==0 and b<=threshold else 3 if pred else 2)
    return bytes(out)
def controls(im):
    spans=[(a,len(bytes.fromhex(h))) for a,h in CHECKS.items()]
    spans += [(a,len(bytes.fromhex(op))+4) for a,(op,_,_) in REFS.items()]
    spans += [(0x439ecb,20)]
    count=0
    for a,n in spans:
        for i in range(n):
            try: audit(im,{a+i:read(im,a+i,1)[0]^1})
            except ValueError: count+=1
            else: raise ValueError('accepted mutation')
    return count
def build(expected):
    command=['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Clto=thin',
             '-Coverflow-checks=true','-Clink-arg=-Wl,--emit-relocs','model.rs','-o','model']
    version=subprocess.check_output(command[:2]+['-V'],text=True).strip()
    require(version=='rustc 1.95.0 (59807616e 2026-04-14)','compiler')
    blobs=[]
    with tempfile.TemporaryDirectory() as tmp:
        for name in ('a','b'):
            p=Path(tmp)/name;p.mkdir();(p/'model.rs').write_bytes((HERE/'model.rs').read_bytes())
            subprocess.run(command,cwd=p,check=True)
            blobs.append((p/'model').read_bytes())
            require(subprocess.check_output([p/'model'])==expected,'scalar vectors')
    require(blobs[0]==blobs[1],'two-build determinism')
    return dict(command=command,compiler=version,identical_builds=2,
                elf_sha256=hashlib.sha256(blobs[0]).hexdigest(),vectors=len(expected))
def main():
    im=load_image(); result=dict(target_sha256=SHA256,observation=audit(im),
        rejected_mutations=controls(im),build=build(vectors(im)),registered_windows=0)
    raw=json.dumps(result,indent=2)+'\n'
    if '--record' in sys.argv: (HERE/'records.json').write_text(raw)
    require(json.loads(raw)==json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_217_2304),'record drift')
    print(raw)
if __name__=='__main__': main()
