from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'parent-unwind'))
from pads import check, inspect, ops
inspect(0x5b2b500,None)
check(0x5b2b500,[(0x5b2b529,0x5b2b5c4,0),(0x5b2b57e,0x5b2b5a5,0),
                 (0x5b2b5b6,0x5b2b5be,1),(0x5b2b5cc,0x5b2b5d9,1)])
for pc in (0x5b2b592,0x5b2b5b6):
    assert pc+6+ops[pc].disp==0x64e4fa0
assert ops[0x5b2b5ad].bytes.hex()=='f048ff08'
assert ops[0x5b2b5b1].operands[0].imm==0x5b2b5d1
assert ops[0x5b2b5d4].operands[0].imm==0x63f0a50
