"""Decode only the two request write sequences, never execute the capture."""
import runpy
from pathlib import Path
from hashlib import sha256
from struct import pack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory

assert __debug__
here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent/'ancestor-batch-exclusion/trace.py'))
edges = {
    0x2e09959: ('lea','rdi, [r15 + 0xb9c]'),
    0x2e099a2: ('mov','qword ptr [rsp + 0x420], rdi'),
    0x2e07f88: ('lea','rsi, [rbx + 0xb8]'),
    0x2e07f95: ('call','0x2e20050'),
    0x2e201a5: ('lea','r13, [rbp + 0x228]'),
    0x2e201b2: ('call','0x24c7c50'),
    0x2e0a6e5: ('call','0x2440270'),
    0x2e0a6ed: ('jne','0x2e0a925'),
    0x2e0a8d3: ('call','0x24c7c50'),
    0x2e0a8eb: ('jae','0x2e0ab61'),
    0x2e0a925: ('mov','byte ptr [rax + 0x38], 0'),
    0x2e0a931: ('mov','qword ptr [rax + 0x2c], rcx'),
    0x2e0a93c: ('mov','dword ptr [rax + 0x34], ecx'),
    0x2e0ad60: ('call','0x2440270'),
    0x2e0ad6b: ('jne','0x2e0b157'),
    0x2e0b104: ('call','0x24c7c50'),
    0x2e0b11c: ('jae','0x2e0b1b7'),
    0x2e0b157: ('mov','byte ptr [rsi + 0x38], 0'),
    0x2e0b163: ('mov','qword ptr [rsi + 0x2c], rax'),
    0x2e0b16e: ('mov','dword ptr [rsi + 0x34], eax'),
    0x2e0b17a: ('call','0x246c9a0'),
}
r['record']([(0x2e098e0,0x2e11140),(0x2e07a00,0x2e08745),(0x2e20050,0x2e20afe),
             (0x2440270,0x244034a),(0x24c7c50,0x24c7e4d),(0x246c9a0,0x246c9e5)],
            [(0x2e098f9,0x2e09900),(0x2e09927,0x2e09932),(0x2e09959,0x2e099ac),
             (0x2e099ed,0x2e099f5),(0x2e07a11,0x2e07a14),(0x2e07f88,0x2e07f9a),
             (0x2e20066,0x2e20071),(0x2e201a5,0x2e201b7),(0x2e0a370,0x2e0a37a),
             (0x2e0a4f0,0x2e0a50e),(0x2e0a681,0x2e0a6f8),(0x2e0a8bb,0x2e0a93f),
             (0x2e0ad1b,0x2e0ad76),(0x2e0b0f5,0x2e0b1ac),(0x2e0b1b7,0x2e0b1c8),
             (0x2440270,0x244034a),(0x24c7c85,0x24c7c98),(0x246c9a0,0x246c9e5)],
            edges, [(a,-1) for a in edges])

decoder = r['decoder']
decoder.detail = True
def stores(start, slot, stamp):
    pos = start-r['va']+r['offset']
    mem = bytearray([0xaa]*64)
    raw = pack('<iII',*stamp)
    for i in decoder.disasm(r['data'][pos:pos+26], start):
        dst, src = i.operands
        assert i.mnemonic == 'mov'
        if src.type == 3:
            assert i.reg_name(src.mem.base) == 'rsp'
            k = src.mem.disp-slot
            value = raw[k:k+src.size]
            reg = dst.reg
        else:
            if src.type == 2:
                value = bytes([src.imm])
            else:
                assert src.reg == reg
            assert len(value) == dst.size
            mem[dst.mem.disp:dst.mem.disp+dst.size] = value
    assert mem[:44]+mem[57:] == b'\xaa'*51
    stamp = unpack_from('<iII',mem,44)
    return (mem[56],*(stamp if stamp[0] else (0,0,0)))

expected = []
for t in [(0,1,2),(-1,86399,1999999999),(2147483647,4294967295,0)]:
    a = stores(0x2e0a925,0x220,t)
    assert a == stores(0x2e0b157,0x908,t)
    expected.append(' '.join(map(str,a)))
    print(t,a)
print(check_output(['rustc','+1.95.0','-V'],text=True).strip())
for _ in range(2):
    with TemporaryDirectory() as tmp:
        exe = Path(tmp)/'check'
        check_output(['rustc','+1.95.0','--edition=2024','-O',here/'check.rs','-o',exe])
        out = check_output([exe],text=True)
        assert out.splitlines() == expected*4
        print('matches',len(out.splitlines()),sha256(out.encode()).hexdigest())
