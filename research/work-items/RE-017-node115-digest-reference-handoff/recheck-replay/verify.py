"""Bind the same tracker at scan, pending update and suffix replacement."""
from pathlib import Path
import runpy
import subprocess

here = Path(__file__).resolve().parent
api = runpy.run_path(str(here.parents[1]/'RE-017-node115-digest-vote-admission/flat-support-replacement/verify.py'))
data = bytearray(api['inputs']())
frames = subprocess.check_output(['readelf','-wf',api['binary']],text=True)
for lo,hi in [(0x5373e40,0x5374b63),(0x5afa3b0,0x5afa5cf),(0x5376f80,0x53779bb)]:
    bounds = f'pc={lo:016x}..{hi:016x}'
    assert bounds in frames
    print(bounds)
for va,op in {
    0x5afa3c4:'mov r15, rdi',0x5afa3c7:'lea rdi, [rsp + 0x60]',
    0x5afa3cc:'mov rsi, r15',0x5afa3d4:'call 0x5373e40',
    0x5373e80:'mov rax, qword ptr [rsi + 0x18]',
    0x5374018:'call 0x4e18e60',0x537411a:'mov qword ptr [rsp + 0x180], rbx',
    0x5374850:'mov rax, qword ptr [rsp + 0x180]',
    0x5374a7c:'mov qword ptr [rax + 0x10], rcx',
    0x5afa3e3:'mov rcx, qword ptr [rsp + 0x70]',
    0x5afa407:'je 0x5afa589',0x5afa422:'add r12, 0x68',
    0x5afa4ba:'lea rsi, [r15 + 0x60]',0x5afa4be:'mov rdx, r13',
    0x5afa4c1:'mov rcx, r14',0x5afa501:'mov rsi, r15',
    0x5afa504:'mov rdx, r13',0x5afa50c:'xor r8d, r8d',
    0x5376f94:'mov rbp, rsi',0x5376fac:'add rsi, 0x18',
    0x5376fef:'movupd xmmword ptr [rbp + 0x28], xmm1',
    0x5376ff4:'movupd xmmword ptr [rbp + 0x18], xmm0',
}.items():
    def decode():
        ins = next(api['md'].disasm(data[va-4096:va-4096+15],va))
        return ins.bytes.hex(),ins.mnemonic+' '+ins.op_str
    raw,got=decode()
    assert got==op,(hex(va),got,op)
    data[va-4096+len(raw)//2-1]^=1
    try:
        assert decode()[1]!=op
    except StopIteration:
        pass
    data[va-4096+len(raw)//2-1]^=1
    print(hex(va),raw,op,'last-byte mutation rejected')
