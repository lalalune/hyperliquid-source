"""Replay the role decision on synthetic account snapshots, without a node process."""
import sys
from pathlib import Path
import capstone

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import verify as target

image = target.x.load_image(expected=target.TARGET)
print(target.TARGET, sys.version.split()[0], capstone.__version__)
print(target.anchors(image))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
from hashlib import sha256
for start, ranges in [
    (0x2bda7c0, [(0x2bda85f, 0x2bda874)]),
    (0x2c05370, [(0x2c05381,0x2c0539c), (0x2c05642,0x2c05681)]),
    (target.HANDLER, [(target.HANDLER,0x2962a38)]),
]:
    _, end = image.exact_fde(start)
    off = image.offset(start)
    body = image.blob[off:off+end-start]
    print(hex(start), hex(end), sha256(body).hexdigest())
    for i in md.disasm(body,start):
        if any(lo <= i.address < hi for lo,hi in ranges):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

m = target.configure(image)
for chain, need in enumerate(target.PRICE):
    for role in range(2):
        for size, token, dup, balance, cost in [
            (0,0,0,need,0),(1,1,1,need,0),(2,1,1,need,0),(2,0,1,0,0),
            (2,0,0,need-1,0),(2,0,0,need,0),(2,0,0,need+1,0),
            (2,0,0,need,2000000000),(2,0,0,need,2000000001)]:
            case = chain,size,token,role,0,0,dup,0,balance,0,cost,0
            result = target.evaluate(m,case)
            print('case',chain,size,token,role,dup,balance,cost,result)
case = 2,2,0,1,0,0,0,0,10000000000,0,0,0
for at, old, new in [(0x29628cf,8,0),(0x29629f3,2,1)]:
    if at == 0x29629f3:
        case = 0,2,0,1,0,0,0,0,199999,0,0,0
    assert image.blob[image.offset(at)] == old
    other = target.evaluate(target.configure(image,{at:new}),case,control=True)
    assert target.evaluate(m,case) != other
    print("mutation",hex(at),old,new,other)
