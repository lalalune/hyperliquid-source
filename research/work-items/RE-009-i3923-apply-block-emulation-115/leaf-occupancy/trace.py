"""Static replay including the two wrapper callers, drain and split FDEs."""
import runpy
from pathlib import Path

t = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                       'shallow-tree-split' / 'trace_split.py'))
ins = t['decoded']
for addr, op, dest in [(0x4ca3db5,'ja',0x4ca3da0),
                       (0x4ca3ff7,'call',0x4ca3140),
                       (0x4ca4159,'call',0x4ca3140),
                       (0x4ca403c,'jne',0x4ca3fa0),
                       (0x4ca449b,'jne',0x4ca4100)]:
    assert (ins[addr].mnemonic, ins[addr].op_str) == (op, hex(dest))
start = 0x4ca3140
end = t['bounds'][start]
pos = start - t['base'] + t['offset']
body = t['image'][pos:pos+end-start]
print('merge FDE', hex(start), hex(end), t['hashlib'].sha256(body).hexdigest())
merge = list(t['md'].disasm(body,start))
assert sum(i.size for i in merge) == len(body)
for i in list(ins.values()) + merge:
    if 0x4ca3d69 <= i.address < 0x4ca3e55 or start <= i.address < end:
        print(f'{i.address:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
