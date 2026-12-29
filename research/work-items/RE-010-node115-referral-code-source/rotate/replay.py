"""MIT. Compare caller-level replacement across both leaf rotation edges."""
from collections import Counter
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
import sys

here = Path(__file__).resolve().parent
with redirect_stdout(StringIO()) as log:
    leaf = run_path(str(here.parent/'replace-leaf/replay.py'))
print(log.getvalue().splitlines()[-1])
prior = leaf['prior']
base, common = prior['base'], prior['common']
print(common['digest'],common['cs'].__version__,base['sp'].check_output(['rustc','-V'],text=True).strip())
bounds = [(0x35a2640,0x35a325d),(0x35273b0,0x3527767),(0x3529160,0x352955e)]
r = base['verify'](bounds,[(0x35a266b,0x35a2673),(0x35a270f,0x35a27b3),
    (0x35a2b7e,0x35a2be9),(0x35a2c24,0x35a2c63),*bounds[1:]],{
    0x35a266b:'movzx r15d, word ptr [rbp + 0x1ee]',0x35a270f:'lea r9d, [r15 - 1]',
    0x35a2749:'movzx esi, word ptr [r12 + 0x1ec]',0x35a2755:'je 0x35a2b7e',
    0x35a275f:'mov rcx, qword ptr [rbx + rsi*8 + 0x1e8]',
    0x35a27a6:'add r15d, edi',0x35a27a9:'cmp r15d, 0xc',0x35a27ad:'jae 0x35a2c24',
    0x35a2b8c:'mov rcx, qword ptr [rbx + 0x1f8]',0x35a2be0:'add r15d, ecx',
    0x35a2be3:'cmp r15d, 0xc',0x35a2be7:'jae 0x35a2c3b',
    0x35a2c2c:'mov esi, 1',0x35a2c31:'call 0x35273b0',0x35a2c36:'inc r13',
    0x35a2c43:'mov esi, 1',0x35a2c48:'call 0x3529160',
    0x35273fe:'mov word ptr [r12 + 0x1ee], bx',0x352740c:'mov word ptr [r15 + 0x1ee], ax',
    0x352753b:'movups xmmword ptr [rcx + rsi*8 + 8], xmm0',
    0x3527573:'movups xmmword ptr [rcx + rdx*4 + 0x110], xmm0',
    0x35291a3:'mov word ptr [r13 + 0x1ee], ax',0x35291ab:'mov word ptr [r15 + 0x1ee], r8w',
    0x3529236:'movups xmmword ptr [rcx + rdi*8 + 8], xmm0',
    0x3529269:'movups xmmword ptr [rcx + rsi*4 + 0x110], xmm0'})
limit = r[0x35a27a9].operands[1].imm
repair = run_path(str(here/'oracle.py'))['repair']
builder = (here.parent/'modify-trees/probe.rs').read_text(encoding="utf-8").split('        if i == 64 || (i + 1)')[0]
probe = (here.parent/'replace-separator/probe.rs').read_text(encoding="utf-8")
data = prior['data']
def fixtures(step):
    return [((157*i%2111).to_bytes(20,'big'), f'p{step*i%2111:04}'.encode()) for i in range(2000)]
for n in [65,68,139,144,297] + globals().get('extra_sizes', []):
    n, step = n if isinstance(n,tuple) else (n,827)
    data[:] = fixtures(step)
    trees = [prior['Index'](side) for side in range(2)]
    for k in range(64,n):
        for tree in trees:
            tree.add(k)
    ordered = sorted(range(n),key=trees[1].key)
    cases = {}
    for _, rows in trees[1].levels[0]:
        if len(rows) == 5:
            cases.update((i,i) for i in rows)
            after = ordered.index(rows[-1])+1
            if after < n:
                cases[ordered[after]] = rows[-1]
    src = f'const INTERNAL:&[u64]=&{list(cases)}; const N:u64={n};\n'
    src += builder.replace('2000u64','N').replace('827',str(step))+'let _=prior;\n}\n'+probe+'\n}'
    out = common['run_probe'](src)
    lines = iter(out.splitlines())
    counts = Counter()
    assert b'p1000' not in [x[1] for x in data[:n]]
    for i,pred in cases.items():
        user,old = data[i]
        for name in (old,b'a0000',b'z0000',b'p1000'):
            line = next(lines)
            code = deepcopy(trees[1])
            source = next(rows for _,rows in code.levels[0] if pred in rows)
            if i != pred:
                parent = next(keys for level in code.levels[1:] for _,keys in level if i in keys)
                parent[parent.index(i)] = pred
            source.remove(pred)
            direction = repair(code,source,limit)
            if '--before' in sys.argv or not direction:
                assert line == 'skip'
                counts['defer'] += 1
                continue
            counts[direction + ('-internal' if i != pred else '-leaf')] += 1
            data[n] = (user,name)
            code.add(n)
            h,*parts = line.split()
            heap = {int(k):bytes.fromhex(v) for k,v in (x.split('=') for x in parts)}
            for tree in (trees[0],code):
                leaf['verify'](tree,bytes.fromhex(h),heap,i,n)
            assert not heap
    assert next(lines,None) is None
    print(n, 'foreign',len(cases)*4,dict(counts),sha256(out.encode()).hexdigest())
