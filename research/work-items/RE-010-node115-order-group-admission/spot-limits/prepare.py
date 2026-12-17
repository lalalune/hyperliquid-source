"""Extend the frozen spot-flags fixture with capacity and base decimals."""
from pathlib import Path

def edit(s, start, end, body):
    i = s.index(start)
    return s[:i] + body + s[s.index(end, i):]

d = Path('work/flag_driver.rs').read_text().replace('chunks_exact(228)', 'chunks_exact(238)')
d = edit(d, '    fn capacity', '\n}\ninclude!', '''
    fn capacity(&self, _:u64)->Option<u64> {panic!("supplied capacity")}
    fn amount(&self, _:u64, _:u64)->Option<u64> {panic!("supplied amount")}''')
d = d.replace('        let metadata =', '''        decimals[5 + index * 2][1] = case[228];
        let metadata =''')
d = d.replace('        let result = fixture(', '''
        use consumer::spot_limits::{Capacities,SpotLimits};
        let limit = u64::from_le_bytes(case[230..238].try_into().unwrap());
        let mut values = vec![(0, 0), (9, u64::MAX)];
        if case[229] != 0 {
            values.insert(1, (5 + index as u64 * 2,limit));
        }
        let capacities = if layout == 5 {
            Capacities::Tree(values.into_iter().collect())
        } else {
            // Rebuild with the first key at physical slot three.
            let mut wrapped = VecDeque::with_capacity(4);
            wrapped.push_front((0,0));
            wrapped.extend(values.into_iter().skip(1));
            Capacities::Ring(wrapped)
        };
        let limits = SpotLimits { metadata: &metadata, capacities: &capacities };
        let result = fixture(''')
d = d.replace('v.check_indexed(input, &mut heap, &query, &markets)', 'v.check_limited(input, &mut heap, &query, &markets, &limits)')
Path('work/limits_driver.rs').write_text(d)

s=Path('work/flag.py').read_text().replace('0x3c11a70,','0x4dc0590,0x57f47c0,0x3c4b1a0,0x3c11a70,')
s=s.replace(',0x5af1d71,0x5af1d8d','')
s=edit(s,'        elif pc==0x5af1d71:', '        m.regs[x.RAX]=int(value)', '')
s=s.replace('    return old(ins)', '''    if pc==0x3c4b261:
        assert m.regs[x.RDI]==0x6476a48
        raise Stop(6)
    if pc==0x5af1d93:
        products[m.regs[x.RAX]]+=1
    return old(ins)''')
s=s.replace('    mem.write(state+0x1588', '''    token=5+2*index
    mem.write(tokens+token*344+73,1,hi)
    entries=[(0,0),(9,2**64-1)]
    if present: entries.insert(1,(token,limit))
    table=state+0x590
    storage=state+0x8000
    if layout==5:
        mem.put_bytes(table,pack('<4Q',2**63,storage,0,len(entries)))
        mem.write(storage+186,2,len(entries))
        for i,(k,v) in enumerate(entries):
            mem.write(storage+8+i*8,8,k)
            mem.write(storage+96+i*8,8,v)
    else:
        mem.put_bytes(table,pack('<4Q',4,storage,3,len(entries)))
        for i,(k,v) in enumerate(entries):
            mem.put_bytes(storage+16*((3+i)%4),pack('<QQ',k,v))
    mem.write(state+0x1588''')
s=edit(s,'    for layout,val','cases=list', '''    maximum=2**64-1
    for layout,index,hi in product([3,5],range(2),[7,*range(8,29),40,255]):
        factor=10**(hi-8) if 8<=hi<=27 else 1
        edge=maximum//factor
        for lots in sorted({0,1,5,6,edge//2,edge//2+1,edge,min(maximum,edge+1),maximum}):
            for present,limit in [(0,0),(1,0),(1,11),(1,maximum),(1,min(maximum,lots*factor*2))]:
                row=bytearray(range(112))
                row[:10]=pack('<QBB',100,0xab,0)
                row[16:36]=pack('<QQI',700,lots,10000+index)
                row[36]=row[54]=0
                yield header,bytes(row),0,0,bytes([3])*20,8,14,8,8,layout,0,hi,present,limit
products=Counter()
''')
s=s.replace('bytes([b,q,c,t,l,v]) for h,r,d,f,i,b,q,c,t,l,v','bytes([b,q,c,t,l,v,u,a])+pack("<Q",z) for h,r,d,f,i,b,q,c,t,l,v,u,a,z')
s=s.replace('count,mode,layout,val)','count,mode,layout,val,hi,present,limit)').replace('flag-driver','limits-driver')
s=edit(s,'assert {key[0]', 'md=capstone', '''assert {key[0] for key in stats}=={2,4,6}
assert {0x4dc0662,0x57f47c0,0x3c4b261,0x3c4b1d1,0x3c4b243,0x5af1da1,0x5af1daf} <= visited
print("multiply tags", products)
assert products[0] and products[1]
for label,mutant in [
    ("strict inequality",lambda n,f,c:n*f<c//2),
    ("skip scaling",lambda n,f,c:n<=c//2),
    ("wrap product",lambda n,f,c:n*f%(2**64)<=c//2)]:
    changes=0
    for j,case in enumerate(cases):
        hi,present,limit=case[-3:]
        lots=int.from_bytes(case[1][24:32],"little")
        if present and lots and 8<=hi<=27:
            changes+=mutant(lots,10**(hi-8),limit)!=(actual[345*j]==4)
    print(label,changes)
    assert changes
''')
s=s.replace('0x3c11a70<=pc<0x3c11b86 or 0x4556d70<=pc<0x4556e91','0x4dc0590<=pc<0x4dc067a or 0x57f47c0<=pc<0x57f48e1 or 0x3c4b1a0<=pc<0x3c4b274')
Path('work/limits.py').write_text(s)
