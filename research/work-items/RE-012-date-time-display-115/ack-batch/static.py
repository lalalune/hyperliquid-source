"""Follow the sequence decoder to its record, reserve and drop paths."""
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
import runpy
record = runpy.run_path(str(Path(__file__).resolve().parent.parent/"ack-record"/"replay.py"))
verify, image, references, rela = (record[k] for k in ("verify","image","references","rela"))

outer = verify(0x1595f40,0x15961e4,"043b06459d2f9998f24fc14c0a395aea05eaa048c9d08350e78a855fbae66601",
               {0x1596002:0x151b190,0x1596024:0x15767d0,0x159613e:0x159ce10,0x159615e:0x15763b0})
seq = verify(0x151b190,0x151b385,"f8f5c612e201f1b7c41f010b7015b211559c0bdb8b1afbf197ee30dc490d2696",
             {0x151b21b:0x158f760,0x151b225:0x151b2a5,0x151b22c:0x151b31d,
              0x151b253:0x1596860,0x151b26f:0x151b2aa,0x151b28f:0x151b1e0,
              0x151b2ca:0x151b2fc,0x151b2e7:0x151b2fc,0x151b2f0:0x151b2e0,
              0x151b363:0x152c7a0,0x151b378:0x152c7a0})
grow = verify(0x14ca7e0,0x14ca844,"bcce68df4054f4c3f19dd44fd564f60ebc41627bf596348208c949eae074f07e",
              {0x14ca815:0x14cab60})
drop = verify(0x152c7a0,0x152c81c,"25cb4e852ae72fd6af94d71275e202b41802c40c59701a43becef90694b56f4c",
              {0x152c7e1:0x152c7d0})
expect = verify(0x1529c40,0x1529c59,"5213bcd4f0a82a100b0fc82fd1a2e17eb9826d902e5432e821ce7eaf00583a8d",{})
slots = dict(references((outer|seq|grow|drop|expect).values()))
assert slots[0x159614f]==0x63ff480 and slots[0x1529c4b]==0x4661c8
assert image[0x4661c8:0x4661d2]==b"a sequence"
print(image[0x4661c8:0x4661d2])
for slot,dest,uses in [(0x63ff498,0x1529c40,[]),(0x64e0060,0x14ca7e0,[0x151b29a]),
                       (0x64df498,0x141e264,[0x14ca83e]),
                       (0x64df4a0,0x635de30,[0x151b2d5,0x151b315,0x151b358,0x152c80c])]:
    row, = re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{dest:x}$",rela,re.M)
    print(row)
    assert all(slots[u]==slot for u in uses)
assert grow[0x14ca80c].operands[1].imm==seq[0x151b2e0].operands[1].imm==40
assert grow[0x14ca806].operands[1].imm==8
assert grow[0x14ca7f5].operands[1].imm==4
