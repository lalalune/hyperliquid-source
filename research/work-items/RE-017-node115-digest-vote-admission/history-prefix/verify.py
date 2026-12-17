"""History inspection and complete collector comparison, Linux x86-64 #115."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

folder = Path(__file__).resolve().parent
api = runpy.run_path(str(folder.parent/'flat-support-replacement'/'verify.py'))
data = bytearray(api['inputs']())
binary = api['binary']
frames = sp.check_output(['readelf','-wf',binary],text=True)
rels = sp.check_output(['readelf','-rW',binary],text=True).splitlines()
registry = json.loads(Path('research/byte-windows.json').read_text())['windows']
sha = lambda x: hashlib.sha256(x).hexdigest()
start,end = 0x2376960,0x2376ca2

def bounds(a,b):
    line = f'pc={a:016x}..{b:016x}'
    assert line in frames
    print(line)

bounds(start,end)
targets = {0x64df480:0x6355830,0x64df498:0x141e264,0x64df4a0:0x635de30}
for got,addr in targets.items():
    line, = [s for s in rels if s.startswith(f'{got:016x} ')]
    assert line.split()[2:] == ['R_X86_64_RELATIVE',f'{addr:x}']
    print(line)
for a in [*targets.values(),0x23874c0,0x231e050]:
    r, = [r for r in registry if int(str(r['start']),0)==a]
    src = r['source']
    pos,n = src['offset'],src['length']
    bounds(a,a+n)
    linked = Path(src['path']).read_bytes()[pos:pos+n]
    assert sha(linked)==src['body_sha256'] and linked==data[a-4096:a-4096+n]
    print(r['id'],r['label'],n,sha(linked))

def check(verbose):
    code = {}
    for a,b in [(0x28b3008,0x28b3019),(0x28b30cb,0x28b30d4),
                (0x28b44b8,0x28b45fd),(start,end)]:
        for i in api['span'](data,a,b,verbose):
            code[i.address]=i
    for va,op in {
        0x28b300d:'lea rcx, [rax + 0x18]',0x28b30ce:'je 0x28b44b8',
        0x28b44bd:'mov rax, qword ptr [rax + 0x30]',0x28b44c4:'setns cl',
        0x28b44c7:'lea rdx, [rax + rax]',0x28b44cb:'cmp rdx, 0x899',
        0x28b44d2:'setb dl',0x28b44d5:'test cl, dl',0x28b44d7:'jne 0x28b45fd',
        0x28b4572:'mov r8d, 2',0x28b45c4:'mov qword ptr [rsp + 0xe8], 0xa',
        0x28b45dd:'call 0x2376960',0x28b45f1:'shl rsi, 3',
        0x2376971:'mov rax, qword ptr [rsi + 0x48]',0x2376981:'dec rax',
        0x23769b8:'lea rcx, [r15 + 0x50]',0x23769c4:'call 0x23874c0',
        0x2376aa0:'mov qword ptr [rax], r15',0x2376b10:'mov qword ptr [rbp + r14*8], r13',
        0x2376b2b:'dec rax',0x2376b70:'lea rax, [r13 + 0x50]',
        0x2376b93:'call 0x23874c0',0x2376c27:'call 0x231e050',
        0x2376c9d:'call 0x63f0a50'}.items():
        i=code[va]
        assert i.mnemonic+' '+i.op_str==op,(hex(va),i.op_str)
    for va,slot in [(0x2376a85,0x64df498),(0x2376a8e,0x64df480),(0x2376c76,0x64df498),
                    (0x2376c94,0x64df4a0),(0x28b45f7,0x64df4a0)]:
        i=code[va]
        assert i.mnemonic=='call' and i.address+i.size+i.operands[0].mem.disp==slot
    return code

ins=check(True)
for va in [0x28b44c5,0x28b44ce,0x28b44d3,0x28b45cc,0x28b45de,
           0x28b45f9,0x23769bb,0x23769c5,0x2376b94,0x2376a90,0x2376c28]:
    data[va-4096]^=1
    try:
        check(False)
    except AssertionError:
        print('rejected',hex(va))
    else:
        raise ValueError(hex(va))
    data[va-4096]^=1

def build(out):
    lib,obj=out/'libvotes.rlib',out/'probe.o'
    sp.run(['rustc','--edition=2024','--crate-name','votes','--crate-type','rlib','-O',
            api['src']/'lib.rs','-o',lib],check=True)
    sp.run(['rustc','--edition=2024','--crate-type','lib','-O','--emit=obj',
            '--extern','votes='+str(lib),folder/'build.rs','-o',obj],check=True)
    symbol, = [s for s in sp.check_output(['nm','-S',obj],text=True).splitlines() if 'collect_keys' in s]
    print(symbol)
    section = '.text.'+symbol.split()[-1]
    block = out/'body'
    sp.run(['objcopy','--dump-section',section+'='+str(block),obj,out/'unused'],check=True)
    body=block.read_bytes()
    assert len(body)==int(symbol.split()[1],16)
    group, = [g for g in sp.check_output(['readelf','-rW',obj],text=True).split('\n\n')
              if g.startswith("Relocation section '.rela"+section+"'")]
    return body,group

with tempfile.TemporaryDirectory() as tmp:
    raw,group=build(Path(tmp))
    assert (raw,group)==build(Path(tmp))
    print(group)
    target=data[start-4096:end-4096]
    assert raw == bytes.fromhex((folder/'collector.hex').read_text())
    print(json.dumps(dict(source_bytes=len(raw),source_sha256=sha(raw),target_bytes=len(target),
                          target_sha256=sha(target),equal=raw==target)))
    assert len(raw)!=len(target)

# Signed guard prevents doubling wraparound from admitting a false skip.
limit = ins[0x28b44cb].operands[1].imm
budget = ins[0x28b45c4].operands[1].imm
cases = [*range(0,2203), (1<<63)-1, 1<<63, (1<<63)+1, (1<<64)-1]
for n in cases:
    skip = n < 1<<63 and (2*n) % (1<<64) < limit
    assert skip == (n <= 1100)
assert budget == 10
print('decoded guard cases',len(cases),'take',budget)
