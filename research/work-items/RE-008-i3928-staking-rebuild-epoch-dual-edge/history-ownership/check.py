"""MIT. Compare concrete history insert edges in the paired writer archive."""
from pathlib import Path
import runpy
import struct

prior = Path(__file__).resolve().parent.parent / 'history-insert'
f = runpy.run_path(str(prior/'check.py'))
node = f['node']
tree, rows, search = 0x3932f00, 0x4536920, 0x4551810
guard, row = 0x38f2e30, 0x4536170
step, value, inner, span = 0x3906900, 0x38f6d60, 0x3934c80, 0x452bde0
free, panic, resume = 0x64df4a0, 0x64df4c0, 0x63f0a50
sizes = {tree:205, rows:308, search:283, guard:97, row:225,
         step:938, value:1277, inner:1065, span:308}
plans = {
    tree:[step,value,step,guard,resume,panic],
    rows:[free,inner,span,span,span,free,panic,row,resume,panic],
    search:[],
    guard:[step,value,step],
    row:[inner,span,span,free,span,free,resume,panic],
}
labels = {tree:'BTreeMap', rows:'drop_in_place', search:'binary_search_by',
          guard:'DropGuard', row:'drop_in_place', step:'dying_next',
          value:'Snapshot', inner:'BTreeMap', span:'Validator', free:'_rjem_sdallocx',
          panic:'panic_in_cleanup', resume:'_Unwind_Resume'}
for va, n in sizes.items():
    f['pair']['r']['RANGES'][hex(va)] = (va,n)
print(node.fdes())
assert node.relative(free)==0x635de30 and node.relative(panic)==0x1680cab
print('slots',hex(node.relative(free)),hex(node.relative(panic)))
for addr, dest in [(0x3cdae5d,tree),(0x3cdae9a,search),(0x3cdaefe,tree),
                   (0x3cdb00a,rows),(0x3cdb017,rows),(0x3cdb204,rows)]:
    data = node.read(addr,5)
    assert data[0]==232 and addr+5+struct.unpack('<i',data[1:])[0]==dest
    print(hex(addr),data.hex(),hex(dest))

def trial():
    code, refs, result = f['compile_map'](f['variant'](f['fragment']))
    assert f['sha'](code)=='6d0881708048431c5fd555046e069e9c423d6003f140ac7f0d4e632065ff4179'
    symbols = {}
    def bind(dest,name):
        assert labels[dest] in name, name
        assert symbols.setdefault(dest,name)==name
    for off, dest in [(269,tree),(351,rows),(362,rows),(451,search),
                      (587,tree),(891,rows),(902,rows),(1306,rows),(1393,rows)]:
        name, = [s for p,k,a,s in refs if (p,k,a)==(off,4,-4)]
        assert code[off-1]==232
        bind(dest,name)
        print('insert',off,name,hex(dest))
    records = []
    scores = []
    for va,n in sizes.items():
        raw, fields = f['body'](result['writer'],symbols[va])
        target = node.read(va,n)
        print(hex(va),symbols[va],len(raw),n,fields)
        print('source',raw.hex(),'target',target.hex())
        records.append((raw,fields))
        if va not in plans:
            assert len(raw)!=n
            continue
        assert len(raw)==n
        placed = bytearray(raw)
        for (p,k,a,name),dest in zip(fields,plans[va],strict=True):
            bind(dest,name)
            assert a==-4 and raw[p:p+4]==bytes(4)
            if dest in (free,panic):
                if (va,p)==(rows,33):
                    assert k==9 and raw[p-3:p].hex()=='4c8b3d' and raw.count(bytes.fromhex('41ffd7'))==1
                else:
                    assert k==9 and raw[p-2:p].hex() in ('ff15','ff25')
            else:
                assert k==4 and raw[p-1] in (232,233)
            struct.pack_into('<i',placed,p,dest-va-p-4)
            print('edge',hex(va+p),hex(dest))
        assert placed==target and placed[:-1]!=target
        for p,*_ in fields:
            bad=placed.copy()
            struct.pack_into('<i',bad,p,struct.unpack_from('<i',placed,p)[0]+1)
            assert bad!=target
        for i in range(n):
            placed[i]^=1
            assert placed!=target
            placed[i]^=1
        scores.append((sum(x==y for x,y in zip(raw,target)),n,len(fields)))
    print('raw,placed,fields',scores,list(map(sum,zip(*scores))))
    return records

assert trial()==trial()
print('PASS two builds, shifted destinations, byte flips, truncation')
