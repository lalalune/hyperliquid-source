"""MIT. Continue both registrations through two internal levels."""
from pathlib import Path
from runpy import run_path
import contextlib, io
here=Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    oracle=run_path(str(here.parent/'root-promotion/replay.py'))
a=oracle['a']
print('RE-010 #3924',a['common']['digest'],a['common']['cs'].__version__,a['sp'].check_output(['rustc','-V'],text=True).strip())
print('root-promotion FDE and 48 operand controls passed')
a['verify']([(0x3ccb770,0x3ccbba4),*oracle['bounds'][1:3]],[
 (0x3ccba15,0x3ccbabc),(0x351abc0,0x351ad01),(0x34fbf8c,0x34fc176),
 (0x351b33d,0x351b355),(0x34fbe37,0x34fbe5b)],{
 0x3ccbaaf:'mov r13, qword ptr [r13 + rbp*8 + 0x458]',0x3ccbab7:'jmp 0x3ccba36',
 0x351b33d:'mov r13, qword ptr [r9 + 0x370]',0x351b34a:'jne 0x351a9f0',
 0x351ac25:'mov qword ptr [r13 + r10*8 + 0x460], rdx',
 0x351ac2d:'mov word ptr [r13 + 0x456], cx',0x351ac98:'mov qword ptr [rcx + 0x370], r13',
 0x351ac9f:'mov word ptr [rcx + 0x454], r12w',
 0x34fbe37:'mov rax, qword ptr [r13]',0x34fbe53:'jne 0x34fb970',
 0x34fc0a9:'mov qword ptr [rbp + rdx*8 + 0x1f8], rsi',0x34fc0b1:'mov word ptr [rbp + 0x1ee], r8w',
 0x34fc118:'mov qword ptr [rcx], rbp',0x34fc11b:'mov word ptr [rcx + 0x1ec], r12w'})
oracle['compare'](here/'probe.rs',200,False)

# Independent monotone recurrence. Only the outermost child can change.
from hashlib import sha256
deep=a['common']['run_probe']((here/'deep.rs').read_text(encoding="utf-8"))
lines=iter(deep.splitlines())
spines=[[5,5],[11,5]]
r=oracle['r']
for i in range(64,900):
    for side,counts in enumerate(spines):
        for level,n in enumerate(counts):
            pcs=[[(0x351a349,0x351a584),(0x351aa56,0x351ad56)],
                 [(0x34fb56c,0x34fb58e),(0x34fb98b,0x34fb9ba)]][side][level>0]
            cap,pivot=[r[pc].operands[-1].imm for pc in pcs]
            if n<cap:
                counts[level]+=1
                break
            counts[level]=pivot+1 if side else cap-pivot
        else:
            counts.append(1)
            print('growth at row',i+1,'index',side,'height',len(counts)-1)
        assert list(map(int,next(lines).split()))==[i,side,*reversed(counts)],(i,side,counts)
assert next(lines,None) is None and [len(c) for c in spines]==[4,4]
print('1672 outer paths, 1800 final lookups, six atomic error cases',sha256(deep.encode()).hexdigest())
