"""RE-011 #3922. Extend the helper checks to cursor stores and RPC outcome."""
import contextlib
import io
from pathlib import Path
import runpy

base=Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()) as output:
    c=runpy.run_path(str(base/"exponent-diagnostics/check.py"))
assert output.getvalue()==(base/"exponent-diagnostics/offline.log").read_text()
print("replayed exponent-diagnostics byte-for-byte")
inspect,ins,reloc=(c[k] for k in ("inspect","ins","relocation"))
inspect([0x16ffcf0,0x5c52460,0x5c525c0,0x17480e0],
        [(0x16ffd34,0x16ffd39),(0x16ffe81,0x16ffe86),(0x5c524b5,0x5c524ba),
         (0x5c525c0,0x5c525e2),(0x5c52633,0x5c5265f),
         (0x174ab57,0x174ab72),(0x174acd1,0x174ad23)])
for start in (0x1700420,0x5c515f0):
    for offset in (0x1c,0x4a,0x54,0x67,0x73,0xa0,0xbe,0x1c2):
        i=ins[start+offset]
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    for offset in (0x1c,0x4a,0x67,0xa0):
        i=ins[start+offset]
        assert i.mnemonic=="mov" and i.operands[0].mem.disp==40
    for off,to in ((0x54,0x1ec),(0x73,0x257),(0xbe,0x236),(0x1c2,0x215)):
        assert ins[start+off].operands[0].imm==start+to
    assert reloc(start+0x251)==0x5c525c0
for pc,dest in [(0x16ffd34,0x1700420),(0x16ffe81,0x1700420),(0x5c524b5,0x5c515f0),
                (0x5c525d3,0x5c52633),(0x5c52633,14),(0x5c5264a,0x5c52670),
                (0x174ab57,0x1700bd0),(0x174acd1,2),(0x174aced,2),(0x174acf6,0)]:
    assert ins[pc].operands[-1].imm==dest
assert ins[0x174ad19].operands[-1].imm & ((1<<64)-1)==(-32000<<32 | 7) % (1<<64)
assert c['read_va'](c['data'],0x480c99,29)==b"Invalid transaction response."
print("tag 2 category 7 code -32000 no data",c['read_va'](c['data'],0x480c99,29).hex())
