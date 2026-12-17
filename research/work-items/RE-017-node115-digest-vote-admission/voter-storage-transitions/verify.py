"""Derive pre-search and post-search predicates from the two insertion FDEs."""
from pathlib import Path
import runpy
import subprocess as sp

folder = Path(__file__).resolve().parent
api = runpy.run_path(str(folder.parent/'flat-support-replacement'/'verify.py'))
data = bytearray(api['inputs']())
frames = sp.check_output(['readelf','-wf',api['binary']],text=True)
for a,b,step,iterator in [(0x2369800,0x2369b21,96,0x2448aa0),
                           (0x234e800,0x234eb21,104,0x24444f0),
                           (0x23a44c0,0x23a4668,0,None),(0x23ba690,0x23ba830,0,None)]:
    bounds = f'pc={a:016x}..{b:016x}'
    assert bounds in frames
    print(bounds)
    body = api['span'](data,a,b,False)
    for i in body:
        if i.mnemonic == 'call' or i.op_str.startswith('rbp, 0x'):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    if step:
        assert any(i.mnemonic=='add' and i.op_str==f'rbp, {step:#x}' for i in body)
        assert any(i.mnemonic=='call' and i.op_str==hex(iterator) for i in body)


def decode(verbose):
    limits = []
    for a,b,d,search,flat,tree,collect,promote,insert,vacant,tail in [
        (0x2dc0820,0x2dc0de7,0,0x24c98a0,0x2dc0a72,0x2dc0b92,0x2369800,
         0x23a44c0,0x24c00f0,0x26dc140,0x2dc0d68),
        (0x2dc0df0,0x2dc1399,0x5d0,0x24cbcb0,0x2dc1042,0x2dc1162,0x234e800,
         0x23ba690,0x24be690,0x26db980,0x2dc131a)]:
        body = api['span'](data,a,b,verbose)
        ins = {i.address:(i.mnemonic+' '+i.op_str) for i in body}
        def expect(addr, op):
            assert ins[addr] == op, (hex(addr),ins[addr],op)
        for va,op in [
            (0x843,'mov r15, qword ptr [rsi]'),(0x846,'mov rax, qword ptr [rsi + 0x18]'),
            (0x84a,'mov rcx, r15'),(0x84d,'neg rcx'),(0x850,'seto cl'),
            (0x853,'cmp rax, 0x20'),(0x857,'setb dl'),(0x85a,'and dl, cl'),
            (0x85c,'cmp dl, 1'),(0x85f,f'jne {0x2dc099d+d:#x}'),
            (0x8ee,f'call {collect:#x}'),(0x98f,'mov qword ptr [r12 + 0x10], 0'),
            (0x99d,'movabs rbx, 0x8000000000000000'),(0x9aa,f'je {tree:#x}'),
            (0x9b8,f'call {search:#x}'),(0x9bd,'test rax, rax'),(0x9c0,'setne cl'),
            (0x9c3,'mov rsi, qword ptr [r12 + 0x18]'),(0x9c8,'cmp rsi, 0x40'),
            (0x9cc,'setae dil'),(0x9d0,'test cl, dil'),(0x9d3,f'je {flat:#x}'),
            (0xa1a,f'call {promote:#x}'),(0xa7f,'test al, 1')]:
            expect(0x2dc0000+va+d,op)
        expect(tree-28,'mov qword ptr [r12], rbx')
        assert f"call {insert:#x}" in ins.values()
        site = next(i.address for i in body if ins[i.address]==f'call {insert:#x}')
        expect(site-9,'mov rsi, rdx')
        expect(site+5,f'jmp {tail:#x}')
        expect(tail+5,'cmp rbx, qword ptr [r12 + 0x18]')
        expect(tail+12,'xor ecx, ecx')
        expect(tail+14,'mov qword ptr [rax], rcx')
        assert f'call {vacant:#x}' in ins.values()
        limits.extend(int(ins[d+va].split(', ')[1],16) for va in [0x2dc0853,0x2dc09c8])
    return limits


args = decode(True)
for va in [0x2dc0856,0x2dc0e29,0x2dc08ef,0x2dc0f89,0x2dc09cb,0x2dc0f9e,
           0x2dc0a1b,0x2dc10af,0x2dc0ad2,0x2dc1327]:
    data[va-4096] ^= 1
    try:
        decode(False)
    except AssertionError:
        print('rejected mutation',hex(va))
    else:
        raise ValueError(hex(va))
    data[va-4096] ^= 1
print('threshold pairs',args,flush=True)
api['differential'](folder,args)
