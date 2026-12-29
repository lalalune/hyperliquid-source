"""MIT. Reuse the paired oracle and fixture with two collisions before the write."""
from pathlib import Path
from runpy import run_path
import contextlib, io
here=Path(__file__).resolve().parent
base=here.parent/'paired-tree-write'
with contextlib.redirect_stdout(io.StringIO()):
    paired=run_path(str(base/'replay.py'))
a=paired['a']
print('RE-010 #3924',a['common']['digest'],a['common']['cs'].__version__,a['sp'].check_output(['rustc','-V'],text=True).strip())
a['verify']([(0x3ccb770,0x3ccbba4),(0x3cc9c90,0x3cca3a2),(0x3c193d0,0x3c1a24b)],
 [(0x3ccb790,0x3ccb7af),(0x3ccb8ad,0x3ccb8c0),(0x3ccba15,0x3ccbabc),
  (0x3cc9e56,0x3cc9ec4),(0x3c19653,0x3c19707)],{
 0x3ccb79d:'cmp rax, 0x20',0x3ccb7a9:'jne 0x3ccb8ad',0x3ccb8ba:'je 0x3ccba15',
 0x3ccba36:'movzx eax, word ptr [r13 + 0x456]',0x3ccbaaf:'mov r13, qword ptr [r13 + rbp*8 + 0x458]',
 0x3c19665:'call 0x3ccb770',0x3c196ec:'call 0x3cc9c90',0x3c196fc:'mov word ptr [rbp], 0xa7',
 0x3cc9e6f:'call 0x4556ea0',0x3cc9e77:'je 0x3cc9f38',0x3cc9e7d:'cmp qword ptr [r15 + 0x18], 0x3f',
 0x3cc9ebf:'call 0x38825b0'})
source=(base/'probe.rs').read_text(encoding="utf-8")
marker='        let before ='
assert source.count(marker)==1
out=a['common']['run_probe'](source.replace(marker,(here/'retry.rs').read_text(encoding="utf-8")+marker))
assert out==paired['out']
for rank,line in enumerate(out.splitlines()):
    print(rank,paired['sha256'](bytes.fromhex(line)).hexdigest())
print('65 mixed retries identical to direct paired oracle, 65 repeated collisions unchanged')
