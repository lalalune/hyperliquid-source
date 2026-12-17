"""Enumerate direct control paths in the caller. No execution of target code."""
import hashlib
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'timeout-size'))
from trace import inspect, ops, v

caller = 0x4fae100
digest = 0x57e8d40
inspect(caller,[0x57e8970,0x595fd20,digest,digest])
inspect(0x5c87d50,None)
inspect(0x155fd80,None)
rows = subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],text=True)

def rip(pc):
    op = ops[pc]
    return pc + op.size + op.disp

def resolve(slot):
    row = next(x for x in rows.splitlines() if x.startswith(f'{slot:016x} '))
    print(row)
    assert 'R_X86_64_RELATIVE' in row
    return int(row.split()[-1],16)

assert resolve(rip(0x4fae2db)) == 0x5c87d50
assert ops[0x5c87e44].op_str == 'qword ptr [rax + 0x20]'
assert resolve(rip(0x4fae2c3)+32) == 0x155fd80
assert ops[0x155fda2].op_str == 'qword ptr [rbx]'
cell = rip(0x4fae2ac)
state = rip(0x4fae241)
assert state == cell+24 == rip(0x4fae2bc)
print(hex(cell),v.read(cell,28).hex())
assert int.from_bytes(v.read(state,4),'little') == 3
init = resolve(cell)
assert init == 0x1568de0
a,b = v.fde(init)
assert a == init
print('initializer boundary',hex(a),hex(b),hashlib.sha256(v.read(a,b-a)).hexdigest())
loc = rip(0x4fae2ca)
path = v.read(resolve(loc),int.from_bytes(v.read(loc+8,8),'little'))
print(hex(loc),path,v.read(loc+16,8).hex())
assert path.endswith(b'/std/src/sync/once.rs')

paths = []
visited = set()
def walk(pc, calls, writes, branches):
    while True:
        assert caller <= pc < 0x4fae2e6
        visited.add(pc)
        op = ops[pc]
        after = pc + op.size
        if op.mnemonic == 'ret':
            paths.append((calls,writes,branches))
            return
        if op.mnemonic.startswith('j'):
            dest = op.operands[0].imm
            if op.mnemonic == 'jmp':
                pc = dest
                continue
            walk(dest,calls,writes,branches+[(hex(pc),True)])
            branches = branches+[(hex(pc),False)]
        if op.mnemonic == 'call':
            calls = calls+[op.operands[0].imm if op.op_str.startswith('0x') else rip(pc)]
        if '[rbx' in op.op_str:
            dst,src = op.operands
            assert op.mnemonic.startswith('mov') and op.op_str.split(',')[0].find('[rbx')>=0
            writes = writes+[(dst.mem.disp,dst.size,src.imm if dst.size==1 else None)]
        pc = after

walk(caller,[],[],[])
assert visited == {pc for pc in ops if caller <= pc < 0x4fae2e6}
print('caller instructions',len(visited))
records = []
for calls,writes,branches in paths:
    print(branches,list(map(hex,calls)),writes)
    if len(writes)>1:
        assert sorted(writes)==[(i,16,None) for i in range(0,64,16)]+[(64,8,None)]
        tag = None
    else:
        assert writes[0][:2]==(0,1)
        tag = writes[0][2]
    records.append((calls,tag))
both = [0x57e8970,0x595fd20]
expected = [(both[:1],None),(both,None),(both,29),(both+[digest],31),
            (both+[digest],46),(both+[digest,digest],30),
            (both+[digest,0x64df9f0,digest],30)]
assert len(records)==7 and all(x in records for x in expected)
for pc in [0x4fae1f4,0x4fae250]:
    assert ops[pc].op_str == 'qword ptr [rsp], 0'
for pc in (0x4fae1ef,0x4fae24b):
    assert ops[pc].op_str == 'qword ptr [rsp + 8], r14'
print('7 normal-return paths verified')
