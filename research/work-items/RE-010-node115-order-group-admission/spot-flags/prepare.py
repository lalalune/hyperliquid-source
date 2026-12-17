"""Reuse the prior caller and compare the same complete output record."""
from pathlib import Path
here = Path(__file__).parent
old = here.parent / 'spot-trigger'
def edit(s, start, end, body):
    i = s.index(start)
    return s[:i] + body + s[s.index(end, i):]

d = (old/'driver.rs').read_text().replace('chunks_exact(226)', 'chunks_exact(228)')
d = edit(d, '    fn blocked_market', '    fn blocked_user',
         '    fn blocked_market(&self, _:u64)->bool{panic!("supplied flag")}\n')
d = d.replace('        let result = fixture(', (here/'driver.inc').read_text()+'        let result = fixture(')
d = d.replace('v.check_spot(input, &mut heap, &query)', 'v.check_indexed(input, &mut heap, &query, &markets)')
Path('work/flag_driver.rs').write_text(d)

s = (old/'replay.py').read_text().replace('0x5af1ba0,','0x3c11a70,0x4556d70,0x5af1ba0,')
s = s.replace('0x5af1bcd,0x5af1ce4','0x5af1ce4')
s = edit(s,'        if pc==0x5af1bcd:', 'pc==0x5af1ce4:', '        if ')
s = s.replace('    tokens=state+', '''    flags=state+128+0x2f8
    addr=state+0x5000
    pairs=[(0,1),(3,1),(2**64-1,1)]
    if val!=254: pairs.insert(1,(index+1,val))
    if layout<5:
        mem.put_bytes(flags,pack('<4Q',5,addr,layout,len(pairs)))
        for i,(k,v) in enumerate(pairs):
            mem.put_bytes(addr+16*((i+layout)%5),pack('<QB7x',k,v))
    elif layout==8:
        # A synthetic internal separator, with the query in the left child.
        mem.put_bytes(flags,pack('<4Q',2**63,addr,1,len(pairs)))
        mem.write(addr+98,2,1)
        mem.write(addr+8,8,3)
        mem.write(addr+100,1,1)
        mem.write(addr+112,8,addr+256)
        mem.write(addr+120,8,addr+512)
        for node,items in [(addr+256,pairs[:-2]),(addr+512,pairs[-1:])]:
            mem.write(node+98,2,len(items))
            for i,(k,v) in enumerate(items):
                mem.write(node+8+8*i,8,k)
                mem.write(node+100+i,1,v)
    elif layout in (5,6):
        mem.put_bytes(flags,pack('<4Q',2**63,addr if layout==5 else 0,0,len(pairs) if layout==5 else 0))
        mem.write(addr+98,2,len(pairs))
        for i,(k,v) in enumerate(pairs):
            mem.write(addr+8+8*i,8,k)
            mem.write(addr+100+i,1,v)
    tokens=state+''')
s = edit(s,'    for mode,tag','cases=list', '''    for layout,val,index,side,lots,mode in product(range(9),[0,1,2,255,254],range(2),range(2),[0,1,6],[1,8]):
        row=bytearray(range(112))
        row[:10]=pack('<QBB',100,0xab,0)
        row[16:36]=pack('<QQI',700,lots,10000+index)
        row[36]=0
        row[54]=side
        yield header,bytes(row),0,0,bytes([3])*20,8,14,8,mode,layout,val
''')
s = s.replace('b,q,c,t','b,q,c,t,l,v').replace('count,mode)','count,mode,layout,val)').replace('spot-trigger-driver','flag-driver')
s = edit(s,'assert {0x517c38f','md=capstone', '''assert {0x3c11b19,0x3c11b68,0x4556d70,0x4556da0,0x3c11ae5,0x517c25e} <= visited
for offset in (24,48,96):
    changed=sum(actual[345*i:345*i+345]!=actual[345*(i+offset):345*(i+offset)+345] for i in range(24))
    assert changed==16
    print("replace zero with",cases[offset][-1],"detected",changed,"of 24")
''')
s = s.replace('0x517c040<=pc<0x517c84d','0x3c11a70<=pc<0x3c11b86 or 0x4556d70<=pc<0x4556e91')
Path('work/flag.py').write_text(s)
