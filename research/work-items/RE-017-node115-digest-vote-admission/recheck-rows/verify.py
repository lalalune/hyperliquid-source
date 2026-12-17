"""RE-009 #3923. Static selector and stack-to-result byte provenance."""
from pathlib import Path
import hashlib, runpy, subprocess
from capstone.x86 import X86_OP_MEM

here = Path(__file__).resolve().parent
api = runpy.run_path(str(here.parent/'flat-support-replacement/verify.py'))
data = bytearray(api['inputs']())
frames = subprocess.check_output(['readelf','-wf',api['binary']],text=True)
for lo,hi in [(0x5373e40,0x5374b63),(0x5afa3b0,0x5afa5cf)]:
    fde = f'pc={lo:016x}..{hi:016x}'
    assert fde in frames
    print(fde,hashlib.sha256(data[lo-4096:hi-4096]).hexdigest())

def verify(verbose):
    instructions = api['span'](data,0x5373e40,0x5374b63,verbose)
    decoded = {i.address:i.mnemonic+' '+i.op_str for i in instructions}
    for va,op in {
        0x5374029:'cmp byte ptr [rdx + 0x20], 0', 0x537402d:'je 0x5374010',
        0x53740c3:'mov rax, qword ptr [rax]', 0x53740c6:'mov qword ptr [rsp + 0x178], rax',
        0x537418a:'lea rax, [rbp + 0x60]', 0x53741a4:'jmp 0x5374010',
        0x53741b8:'call 0x513cef0', 0x53741c8:'je 0x5374010',
        0x53742a8:'call 0x36c7f70', 0x53742bb:'je 0x5374130',
        0x53743b1:'call 0x5349140', 0x53747d0:'seta bl',
        0x537482f:'je 0x5374130', 0x537482a:'lea rbx, [rsp + 0x18]',
        0x5374858:'mov byte ptr [rax + 0x20], 0',
        0x53748b1:'call 0x52396c0', 0x53748c0:'call 0x583a870',
        0x5374979:'call 0x521b8a0', 0x5374985:'call 0x5856030',
        0x5374a31:'mov rcx, qword ptr [rsp + 0x178]',
        0x5374a39:'mov qword ptr [rsp + 0x10], rcx',
        0x5374a53:'jne 0x5373fa3', 0x5374a67:'jmp 0x5373fa3',
        0x5373fab:'imul rcx, rbx, 0x68', 0x5373ffc:'inc rbx',
        0x5373fff:'mov qword ptr [rsp + 0xb8], rbx'
    }.items():
        assert decoded[va]==op,(hex(va),decoded[va])

    # Abstract straight-line transfers, ignoring helper-internal storage.
    # rax denotes the entry at selector write and the result allocation at append.
    mem,regs={},{}
    def moves(lo,hi,out):
        for i in api['span'](data,lo,hi,False):
            assert i.mnemonic in ('mov','movups','movaps','movupd','movapd')
            dst,src=i.operands
            read=src.type==X86_OP_MEM
            m=src if read else dst
            base=i.reg_name(m.mem.base)
            assert i.reg_name(m.mem.index)==('rcx' if out=='result' and not read else None)
            offset=m.mem.disp
            if base=='rbx':
                base,offset='rsp',offset+24
            if base=='rax':
                base=out
            keys=[(base,offset+j) for j in range(m.size)]
            if read:
                regs[dst.reg]=[mem.get(k,k) for k in keys]
            else:
                assert len(regs[src.reg])==m.size
                mem.update(zip(keys,regs[src.reg]))
    moves(0x537483e,0x5374850,'entry')
    moves(0x537485c,0x537488a,'entry')
    moves(0x53749fe,0x5374a16,'entry')
    # Remaining bytes of the staging row are the key and two opaque headers.
    for j in range(72):
        mem['rsp',16+j]=('staged',j)
    moves(0x5373faf,0x5373ffc,'result')
    for j in range(32):
        assert mem['entry',33+j]==mem.get(('result',72+j))==('rbp',j)
    for j in range(72):
        assert mem['result',j]==('staged',j)
    if verbose:
        print('32 digest bytes at entry+33 and result+72; 72 staged prefix bytes preserved')

verify(True)
for va in (0x537402d,0x537418d,0x53742bb,0x537482f,0x537485b,0x5374869,
           0x5374872,0x53748b2,0x537497a,0x5374a15,0x5374a53,0x5373fae,0x5373fb8):
    data[va-4096]^=1
    try:
        verify(False)
    except AssertionError:
        print('mutation rejected',hex(va))
    else:
        raise ValueError(hex(va))
    data[va-4096]^=1
