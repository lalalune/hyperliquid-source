"""Static comparison witnesses and differential against independent Rust."""
from pathlib import Path
import hashlib
import itertools
import runpy
import struct
import subprocess as sp
import tempfile

here = Path(__file__).resolve().parent
api = runpy.run_path(str(here.parents[1]/'RE-017-node115-digest-vote-admission/flat-support-replacement/verify.py'))
data = bytearray(api['inputs']())
frames = sp.check_output(['readelf','-wf',api['binary']],text=True)
for a,b in [(0x51520f0,0x51528fb),(0x5afa030,0x5afa1ee),(0x4de0540,0x4de0907),(0x5377df0,0x5378214)]:
    bound = f'pc={a:016x}..{b:016x}'
    assert bound in frames
    print(bound)
section, = [s for s in sp.check_output(['readelf','-WS',api['binary']],text=True).splitlines() if ' .rodata ' in s]
assert int(section.split()[3],16)==int(section.split()[4],16)==0x430400
print(section)

def check(verbose):
    code = {}
    for a,b in [(0x5afa044,0x5afa0cf),(0x4de0751,0x4de078b),(0x5152177,0x5152191),
                (0x515228f,0x515231b),(0x515241a,0x51524ae),(0x515259e,0x51525cf),
                (0x515269d,0x51526a8),(0x51527e2,0x5152826)]:
        for i in api['span'](data,a,b,verbose):
            code[i.address] = i
    for va,op in {
        0x5afa048:'mov rax, qword ptr [rsi + 0x78]',0x5afa04e:'sub rax, 0x3e8',
        0x5afa054:'cmovae rsi, rax',0x5afa05d:'mov qword ptr [rsp + 0x40], 0',
        0x5afa0a0:'call 0x4de0540',0x4de0786:'call 0x51520f0',
        0x5152186:'mov r15, qword ptr [rax]',0x5152291:'je 0x51522d4',
        0x51522ca:'cmp dword ptr [r15], edx',0x51522cd:'setge dl',
        0x51522d0:'je 0x51522fb',0x51522d2:'jmp 0x5152313',
        0x51522f3:'cmp dword ptr [r15], edx',0x51522f6:'setge dl',0x51522f9:'jne 0x5152313',
        0x51522fd:'cmp dword ptr [r15 + 4], ecx',0x5152301:'setae dl',0x5152304:'jne 0x5152313',
        0x5152308:'cmp dword ptr [r15 + 8], eax',0x515230c:'jb 0x515231b',
        0x515230e:'jmp 0x515259e',0x5152313:'test dl, dl',0x5152315:'jne 0x515259e',
        0x515241c:'je 0x5152455',0x515244b:'cmp dword ptr [r15], edx',
        0x515244e:'setge dl',0x5152451:'je 0x515247c',0x5152453:'jmp 0x5152491',
        0x5152474:'cmp dword ptr [r15], edx',0x5152477:'setge dl',0x515247a:'jne 0x5152491',
        0x515247e:'cmp dword ptr [r15 + 4], ecx',0x5152482:'setae dl',0x5152485:'jne 0x5152491',
        0x5152489:'cmp dword ptr [r15 + 8], eax',0x515248d:'jae 0x5152495',
        0x515248f:'jmp 0x51524ae',0x5152491:'test dl, dl',0x5152493:'je 0x51524ae',
        0x51524a5:'cmp rcx, qword ptr [rdx]',0x51524a8:'jb 0x515269d',
        0x51525bb:'call 0x5377df0',0x51525c9:'je 0x51527e9',
        0x515269d:'inc rcx',0x51526a0:'mov qword ptr [rax], rcx',0x51526a3:'jmp 0x51527e9',
        0x51527ed:'dec qword ptr [rax]',0x5152821:'call 0x4d31c60'}.items():
        ins = code[va]
        assert ins.mnemonic+' '+ins.op_str==op,(hex(va),ins.op_str)
    for base in [0x51522dc,0x515245d]:
        for offset,reg,delta in [(0,'rcx',4),(7,'rax',8),(14,'rdx',0)]:
            i = code[base+offset]
            assert i.mnemonic=='lea' and i.op_str.startswith(reg+', [rip')
            assert i.address+i.size+i.operands[1].mem.disp==0x4679d0+delta
    fallback = struct.unpack_from('<III',data,0x4679d0)
    assert fallback==(0x7fffd6de,86399,999999999)
    return fallback,code[0x5afa04e].operands[1].imm

fallback,floor = check(True)
print('fallback',data[0x4679d0:0x4679dc].hex(),fallback,'floor',floor)
for va in [0x5afa050,0x4de0787,0x51522ce,0x51522f7,0x5152302,0x515230c,0x5152316,
           0x515244f,0x5152460,0x5152478,0x5152483,0x515248d,0x5152493,0x51524a9,
           0x51525bc,0x51525ca,0x515269f,0x51526a4,0x51527ef,0x5152822,0x4679d0,0x4679d4,0x4679d8]:
    k = va if va < 0x500000 else va-4096
    data[k] ^= 1
    try:
        check(False)
    except (AssertionError,KeyError):
        print('rejected',hex(va))
    else:
        raise ValueError(hex(va))
    data[k] ^= 1

# Algebraic oracle for the verified CMP/SETGE, SETAE, JB/JAE sequences.
def reached(a,b):
    if a[0]!=b[0]:
        diff=(a[0]-b[0])&0xffffffff
        overflow=(a[0]^b[0])&(a[0]^diff)
        return ((diff^overflow)>>31)==0
    if a[1]!=b[1]:
        return a[1]>=b[1]
    return not a[2]<b[2]

values = [0,1,0x7fffffff,0x80000000,0xffffffff]
clocks = [fallback,(*fallback[:2],fallback[2]-1),*(itertools.product(values,repeat=3))]
cases,expected=[],[]
for n,flags,now in itertools.product([999,1000,1001,1002,1003],range(4),clocks):
    for j,x in enumerate(values):
        for idx in range(3):
            a,b=list(now),list(now)
            a[idx]=x
            b[idx]=values[-1-j]
            cases.append(' '.join(map(str,[n,flags,*now,*a,*b])))
            if reached(now,fallback if flags&1 else a):
                expected.append('XXX')
            elif reached(now,fallback if flags&2 else b):
                expected.append(''.join('E' if used<n-floor else 'K' for used in range(3)))
            else:
                expected.append('KKK')
with tempfile.TemporaryDirectory() as tmp:
    lib,exe=Path(tmp)/'libhandoff.rlib',Path(tmp)/'compare'
    rust=['rustc','--edition=2024','-O']
    sp.run([*rust,'--crate-type=rlib','--crate-name=handoff','src/node115-digest-reference-handoff/lib.rs','-o',lib],check=True)
    sp.run([*rust,here/'compare.rs','--extern','handoff='+str(lib),'-o',exe],check=True)
    raw=sp.check_output([exe],input='\n'.join(cases)+'\n',text=True)
    assert raw.splitlines()==expected
    print(len(expected),'triples',len(expected)*3,'decisions',hashlib.sha256(raw.encode()).hexdigest())
