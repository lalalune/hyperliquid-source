"""Resolve the variant-zero size entry and both certificate branches."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'timeout-size'))
from trace import inspect, ops, v

word, small, key, hash32 = 0x5822b90, 0x58220e0, 0x58223a0, 0x5822370
cert, stamp, timeout, optional = 0x59668d0, 0x4ecacb0, 0x4de6670, 0x4e05550
inspect(0x5823db0, None)
table = 0x5823def + ops[0x5823de8].disp
raw = v.read(table, 4)
print('slot zero', hex(table), raw.hex())
assert table == 0x935c44 and table + int.from_bytes(raw,'little',signed=True) == 0x5823df8
assert ops[0x5823ddf].op_str == 'qword ptr [rsp + 0x40], 1'
assert ops[0x5823e02].op_str == '0x5967290'
assert ops[0x5823ea8].mnemonic == 'js'
assert ops[0x5823eb9].op_str == 'rdi, r13'
inspect(0x5967290, [key,word,hash32,stamp,small,cert,small,word,cert,timeout,optional])
for tag, addr in enumerate([0x5967346,0x59673f3]):
    ins = ops[addr]
    va = addr + ins.size + ins.disp
    data = v.read(va,4)
    print('parent tag',hex(va),data.hex())
    assert int.from_bytes(data,'little') == tag
inspect(stamp,[word,small])
inspect(hash32,[])
inspect(small,[])
inspect(optional,[cert])
inspect(cert,[word]*5+[hash32,0x5201150,0x58275b0])
inspect(0x5201150,[word,key,0x58223d0,0x58223d0])
inspect(0x58223d0,[word]*4)
inspect(0x58275b0,[word,0x5967f70])
assert ops[0x520140f].mnemonic == 'inc'
assert ops[0x582237a].op_str == 'rax, 0x20'
assert ops[0x4ecad61].mnemonic == 'cmovns'
