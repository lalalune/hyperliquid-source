"""Static parent lookup and action handoff, RE-008."""
from pathlib import Path
import runpy

assert __debug__
r = runpy.run_path(str(Path(__file__).resolve().parents[1]/'ancestor-batch-exclusion/trace.py'))
edges = {
    0x2e07dc6: ('movabs','r12, 0x8000000000000001'),
    0x2e07df1: ('movups','xmm0, xmmword ptr [rax + 0x48]'),
    0x2e07df5: ('movups','xmm1, xmmword ptr [rax + 0x58]'),
    0x2e07df9: ('movaps','xmmword ptr [rsp + 0x270], xmm1'),
    0x2e07e01: ('movaps','xmmword ptr [rsp + 0x260], xmm0'),
    0x2e07e48: ('je','0x2e07e7d'),
    0x2e07e6e: ('call','0x243cbb0'),
    0x2e07e78: ('jmp','0x2e08282'),
    0x2e07ea6: ('call','0x24c5ba0'),
    0x2e07ead: ('jne','0x2e08282'),
    0x2e07eba: ('jae','0x2e08282'),
    0x2e07f57: ('jne','0x2e07d1c'),
    0x2e0828f: ('lea','rcx, [rsp + 0x260]'),
    0x2e0829e: ('mov','r8d, 4'),
    0x2e082a4: ('call','0x2e20050'),
    0x2e082b1: ('je','0x2e08058'),
    0x2e082de: ('jmp','0x2e07fd9'),
    0x2e08004: ('add','r12, 6'),
    0x2e0802d: ('imul','rdi, r14, 0x178'),
}
r['record']([(0x2e07a00,0x2e08745),(0x2e20050,0x2e20afe)],
            [(0x2e07d80,0x2e07f5d),(0x2e08282,0x2e082e3),(0x2e07fd9,0x2e08058),
             (0x2e20050,0x2e200a7),(0x2e2093b,0x2e20977)],edges,[(a,-1) for a in edges])

# Check all single bits through the two independent copies. The second
# copy aliases the return slot, so cannot supply the call payload there.
decoder = r['decoder']
decoder.detail = True
va = 0x2e07df1
pos = va-r['va']+r['offset']
copies = list(decoder.disasm(r['data'][pos:pos+0x30],va))
assert len(copies)==8
def route(key, omit=None):
    regs, stack = {}, bytearray(0x280)
    for i in copies:
        if i.address == omit:
            continue
        dst,src = i.operands
        assert i.mnemonic in ('movups','movaps') and src.size == dst.size == 16
        if src.type == 3:
            at = src.mem.disp-0x48
            regs[dst.reg] = key[at:at+16]
        else:
            at = dst.mem.disp
            stack[at:at+16] = regs[src.reg]
    return stack[0x260:0x280],stack[0x80:0xa0]
keys = [(1<<i).to_bytes(32,'little') for i in range(256)]
assert all(route(k)==(k,k) for k in keys)
print('both key copies',len(keys))
for addr in [0x2e07df9,0x2e07e01]:
    errors = sum(route(k,addr)[0]!=k for k in keys)
    assert errors == 128
    print('omitting',hex(addr),'errors',errors)
