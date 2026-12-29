"""Read the two literal templates from the ELF and compare complete retained-list output."""
import hashlib
import itertools
import json
import subprocess
import sys
import tempfile
from decimal import Decimal
from pathlib import Path
sys.path.insert(0, "tools")
from freeze_snapshot_115 import read_va
binary=Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(binary).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
def fragments(address):
    result = []
    for _ in range(3):
        size = read_va(binary,address,1)[0]
        result.append(read_va(binary,address+1,size).decode("ascii"))
        assert read_va(binary,address+1+size,1)==bytes([192])
        address += size+2
    assert read_va(binary,address,1)==bytes([0])
    return result

cap = fragments(0x449121)
missing = fragments(0x43af28)
kinds = [read_va(binary,addr,count).decode() for addr,count in [(0x45a114,4),(0x459ec4,4),(0x7bd36c,12)]]
sources = [read_va(binary,0x79c41b,6).decode(),read_va(binary,0x79c421,9).decode()]
raw, wanted = [], []
for key,lane,src,qty in itertools.product([0,9999,10000,99899999,99900000,2**64-1],
                                        range(3),[0,1],[-1,123,2*10**18,2*10**18+500000,3*10**18+125000]):
    raw.append(f"{key} {lane} {src} {qty}")
    if qty==123:
        wanted.append("1")
        continue
    wanted.append("0")
    mapped=key if key < 10000 else key+100000 if key<99900000 else 2**32-1
    amount = Decimal(str(float(max(qty,0))/1e6))
    number = format(amount.normalize(),"f")
    wanted.append("".join(x+y for x,y in zip(cap,[str(mapped),kinds[lane],number])))
    wanted.append("".join(x+y for x,y in zip(missing,[sources[src],str(mapped),kinds[lane]])))
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    dep=json.dumps(str(Path("src/node115-price-list-retain").resolve()))
    (root/"Cargo.toml").write_text('[package]\nname="observe-retained-price"\nversion="0.1.0"\nedition="2024"\n'
                                 '[[bin]]\nname="observe"\npath="observe.rs"\n[dependencies]\n'
                                 'node115-price-list-retain={path='+dep+'}\n', encoding="utf-8")
    (root/"observe.rs").write_bytes(Path(__file__).with_name("observe.rs").read_bytes())
    got=subprocess.run(["cargo","run","--quiet","--offline","--manifest-path",str(root/"Cargo.toml")],
                       input="\n".join(raw),capture_output=True,check=True,text=True).stdout.splitlines()
assert len(got)==len(wanted)
for i,(actual,reference) in enumerate(zip(got,wanted)):
    assert actual==reference,(i,actual,reference)
print(f"{len(raw)} price-list cases matched the target templates, retention and rendered amounts")
