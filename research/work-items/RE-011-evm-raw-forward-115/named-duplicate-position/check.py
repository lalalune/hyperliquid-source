"""Offline duplicate-key projection. Reuse the missing-field probe and common tail."""
import runpy
from pathlib import Path

here = Path(__file__).resolve().parent
common = here.parent / "named-missing-position"
api = runpy.run_path(str(common / "check.py"))
api["trace"]()
api["inspect"]([0x1707920,0x5c56b60,0x16ffc80],[
    (0x1707a35,0x1707b83),(0x1707f23,0x1707f74),(0x1707e42,0x1707e9d),
    (0x1707ec7,0x1707ef2),(0x5c56c57,0x5c56d06),(0x16ffc80,0x16ffcbe)])
imm=api["imm"]
assert api["base"]["slot"](0x1707a67)==0x5c56b60
assert imm(0x5c56c57)==34
assert imm(0x1707ab4)==0x1707f23 and imm(0x1707f65)==0x1742090
assert imm(0x1707b1f)==0x1702c60 and imm(0x1707b30)==0x1707ec7
assert imm(0x1707f6f)==0x1707d8e and imm(0x1700aac)==0x16ffc80
assert imm(0x16ffca6)==0x5c56920
ws={i for i in range(64) if imm(0x1700a2b)&(1<<i)}
colon=imm(0x1707b02)
assert ws=={9,10,13,32} and colon==58
inputs=[]
for first in ['[]','[0,255]','"0x"','"ff"']:
    for key in ['"bytes"',r'"b\u0079tes"',r'"byte\u0073"']:
        for middle in ['', '"é":"界",', '\n"nested":{"bytes":[]},']:
            for pad in ['', ' ', '\t\r', '\n', '\r\n   ', ' '*256]:
                prefix='{"bytes":'+first+','+middle+key
                for tail in [':null}', ':[999],"bytes":[]}']:
                    suffix=(pad+tail).encode()
                    count=next(i for i,b in enumerate(suffix) if b not in ws)
                    assert suffix[count]==colon
                    inputs.append((prefix+pad+tail,prefix+pad[:count]))
api["compare"](common,api["expected"](0x1707f56,inputs))

# Counterfactual: stop immediately after the second key, ignoring cleanup.
no_skip=[(request,prefix.rstrip(" \t\r\n")) for request,prefix in inputs]
actual=api["expected"](0x1707f56,inputs)
mutated=api["expected"](0x1707f56,no_skip)
changed=sum(a!=b for a,b in zip(actual,mutated))
assert changed==362
print("cursor mutation differs",changed,"of",len(actual))
