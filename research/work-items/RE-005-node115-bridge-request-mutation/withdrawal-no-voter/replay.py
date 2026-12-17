"""Static #115 selected second descriptor, from repository root."""
import contextlib
import io
import runpy
import subprocess
from pathlib import Path

with contextlib.redirect_stdout(io.StringIO()) as log:
    data = runpy.run_path(str(Path(__file__).parent.parent/'withdrawal-selection/replay.py'))
print(*log.getvalue().splitlines()[:10], sep='\n')
records, image, cs, code = (data[k] for k in ('records','image','decoder','code'))
bounds = [(0x37c6450,0x37c658c),(0x37c9b00,0x37c9c14),(0x34affe0,0x34afff3),
          (0x1680c90,0x1680cab),(0x35c1c20,0x35c1cea),(0x35c1cf0,0x35c1d92)]
records('-wf', *(f'pc={a:016x}..{b:016x}' for a,b in bounds))
records('-WS','.rodata           PROGBITS        0000000000430400 430400')
records('-Wr','00000000064e1f18  0000000000000008 R_X86_64_RELATIVE                         1680c90')
for a,b in bounds:
    for i in cs.disasm(image[a-4096:b-4096],a):
        code[i.address] = i
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
    assert i.address+i.size == b

def check(va, expected):
    i = code[va]
    print(hex(va),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
    def matches(ins):
        return ins.mnemonic+' '+ins.op_str == expected
    assert matches(i)
    bad = bytearray(i.bytes)
    bad[-1] ^= 1
    assert not any(matches(x) for x in cs.disasm(bad,va))

for va,expected in {
    0x368a003:'movabs r15, 0x8000000000000000',
    0x368a148:'mov rcx, qword ptr [rax + 0x20]',0x368a14c:'cmp rcx, r15',
    0x368a14f:'jne 0x368a0b8',0x368a155:'mov rcx, qword ptr [rax + 0x28]',
    0x368a15b:'mov r8, rcx',0x368a15e:'test rcx, rcx',0x368a165:'je 0x368a16b',
    0x368a167:'mov r8, qword ptr [rax + 0x38]',0x368a1cd:'mov qword ptr [rsp + 0x48], r8',
    0x368a1ea:'lea rdi, [rsp + 8]',0x368a1ef:'call 0x37c6450',
    0x3689a76:'cmp qword ptr [r15 + 0x20], rax',0x3689a7a:'je 0x3689abf',
    0x3689abf:'mov rcx, qword ptr [r15 + 0x28]',0x3689ac5:'mov rdi, rcx',
    0x3689ac8:'test rcx, rcx',0x3689ace:'je 0x3689ad4',
    0x3689ad0:'mov rdi, qword ptr [r15 + 0x38]',0x3689b28:'mov qword ptr [rsp + 0x68], rdi',
    0x3689b43:'lea rdi, [rsp + 0x28]',0x3689b48:'call 0x37c9b00',
    0x37c656e:'call 0x35c1c20',0x37c6576:'call 0x34affe0',
    0x37c9bf6:'call 0x35c1cf0',0x37c9bfe:'call 0x34affe0',
    0x34affe8:'mov esi, 0x47',
}.items():
    check(va,expected)
for a,b in bounds[:2]:
    check(a+5,'mov rax, qword ptr [rdi + 0x40]')
    check(a+9,'test rax, rax')
    check(a+12,f'jne {a+22:#x}')
    check(a+14,'xor eax, eax')
    assert [v for v,i in code.items() if a<=v<b and i.mnemonic=='ret']==[a+21]
for va,dst in [(0x34affe1,0x797d20),(0x34affed,0x64e1f18)]:
    i = code[va]
    assert va+i.size+i.disp==dst
message = image[0x797d20:0x797d20+71]
assert message == b'attempted to instantiate uninhabited type `hard_quorum_policy::NoVoter`'
print(message, '35 instruction mutations rejected')
for profile in ([],['--release']):
    result = subprocess.check_output(['cargo','test','--locked','--offline','--manifest-path',
        'src/bridge/Cargo.toml',*profile,'--','--test-threads=1','--nocapture'],text=True)
    for line in result.splitlines():
        if line.startswith('test result:'):
            print(profile,line.split('; finished')[0])
    for side,size in [('At80',808),('AtB8',16)]:
        for root,n in [(0,255),(9,0),(9,1)]:
            remaining = n if root else 0
            status = 'Err(NoVoter)' if remaining else 'Ok(true)'
            releases = [] if remaining else ([(root,size)] if root else [])+[(7,288)]
            trace = f'{side} {root} {n} {status} {releases}'
            assert result.count(trace)==1
            print(trace)
