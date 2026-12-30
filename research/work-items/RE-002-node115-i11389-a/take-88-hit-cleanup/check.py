"""RE-002 #11389. Follow the outer sort and clone cleanup to its Vec drop."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import runpy
import tempfile
from types import FunctionType

here = Path(__file__).resolve().parent
prior = here.parent/'take-88-vector-cfi'
log = io.StringIO()
with redirect_stdout(log):
    c = runpy.run_path(str(prior/'compare.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
s, e, r, m = (c[k] for k in ('s','e','r','model'))
print('node',s['sha'](s['elf']),'prior replay',s['sha'](log.getvalue().encode()))
outer, va = 0x2f10640, 0x2f12b90
row = m['frames'][va]
print(row)
# Reuse the frame comparator with the second record's independent coordinates.
fv, cv, lv = [int(row[k],16) for k in ('fde_va','cie_va','lsda_va')]
compare = FunctionType(c['compare'].__code__, dict(c, row=row, va=va, fv=fv, cv=cv, lv=lv))
sites = m['sites'](outer)
ins = {i.address:i for i in e['md'].disasm(s['body'](outer,1127),outer)}
for a,i in ins.items():
    if a>=0x2f10a28 or a in (0x2f1091e,0x2f1092b,0x2f109c5):
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or '-')
assert not any(b<=0x2f10a3e-outer<b+n for b,n,_,_ in sites)
for a,pad,action in [(0x2f10a50,0x2f10a8c,0),
                     (0x2f10a63,0x2f10a8c,0),(0x2f109c5,0x2f10a6e,0),
                     (0x2f10a94,0x2f10aa1,1)]:
    match, = [(outer+t,x) for b,n,t,x in sites if b<=a-outer<b+n]
    print(hex(a),hex(match[0]),match[1])
    assert ins[a].mnemonic=='call' and match==(pad,action)
assert ins[0x2f1091e].op_str==ins[0x2f10a8f].op_str=='rdi, [rsp + 0x48]'
assert ins[0x2f10a94].op_str==hex(va)
assert m['sites'](va)==[(16,8,58,0),(24,68,0,0)]
def check(tmp):
    items = r['build'](tmp,4,m['src'])
    one,two = sorted(x for x in items if '53drop_in_place' in x[1] and 'Output' in x[1])
    frames,diff = compare(two)
    other,bad = compare(one)
    assert other==frames and not diff and bad==[7,26,60,63,86]
    pair = two[2]
    assert 'Output' in pair[1][0]['symbol']
    fixed = e['place'](va,pair,[('Output',4,s['slice_va']),s['release'],s['release'],m['resume']])
    e['measure'](s['body'],va,pair,fixed)
    return frames,pair
with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    assert check(a)==check(b)
