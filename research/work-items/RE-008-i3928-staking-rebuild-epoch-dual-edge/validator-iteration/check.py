"""MIT. Identify both levels of snapshot tree traversal in one writer archive."""
from pathlib import Path
import contextlib
import io
import runpy
import struct

prior = Path(__file__).resolve().parent.parent / 'history-iterator'
with contextlib.redirect_stdout(io.StringIO()) as log:
    it = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
f, node, pair = (it[k] for k in ('f','node','pair'))
va = 0x3909890
pair['r']['RANGES']['validator_next'] = (va,938)
frames = node.fdes()
print('RE-008 #3928 #115',pair['r']['DIGEST'])
for addr in [0x3934c80,0x38f6d60,va,it['va']]:
    print(frames[addr])
for addr in [0x3934ce8,0x3934d31,0x38f6e0b,0x38f6e67]:
    code = node.read(addr,5)
    assert code[0]==232 and addr+5+struct.unpack('<i',code[1:])[0]==va
    print('caller',hex(addr),code.hex(),hex(va))

def trial():
    # Reuse the paired build, including the original placement and data checks.
    with contextlib.redirect_stdout(io.StringIO()) as report:
        rows = it['compare']()
    print('build report',f['sha'](report.getvalue().encode()))
    target = node.read(va,938)
    print('target',target.hex())
    scores = []
    for outer_diff,name,raw,refs,data in rows:
        placed = bytearray(raw)
        assert len(data)==2
        for (p,k,a,s),(off,kind,dest) in zip(refs,it['plan'],strict=True):
            assert (p,k,a)==(off,kind,-4)
            struct.pack_into('<i',placed,p,dest-va-p-4)
        diff = [i for i,(a,b) in enumerate(zip(target,placed,strict=True)) if a!=b]
        print(name,'history differences',outer_diff,'validator differences',len(diff))
        scores.append((outer_diff,len(diff)))
        if diff:
            continue
        assert outer_diff and placed[:-1]!=target
        print('raw',raw.hex(),refs,'raw equal',sum(x==y for x,y in zip(raw,target)))
        print('plan',it['plan'],'data',data)
        # The matched symbol must also be the iterator selected by both
        # mismatching Rust destructors in the 16-unit ownership replay.
        for origin in [0x3934c80,0x38f6d60]:
            line = next(x for x in it['log'].getvalue().splitlines() if x.startswith(hex(origin)+' _'))
            assert line.count(name.split('.llvm.')[0])==2
            print('cross-build symbol stem',hex(origin),name.split('.llvm.')[0])
        for p,_,dest in it['plan']:
            bad = placed.copy()
            struct.pack_into('<i',bad,p,dest-va-p-3)
            assert bad!=target
        for i in range(len(placed)):
            placed[i]^=1
            assert placed!=target
            placed[i]^=1
    print(scores)
    assert sum(d==0 for _,d in scores)==1
    return rows

assert trial()==trial()
print('PASS two builds, wrong iterators, shifted destinations, truncation, byte flips')
