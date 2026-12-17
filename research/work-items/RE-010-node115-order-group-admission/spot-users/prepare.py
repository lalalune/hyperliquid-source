"""Keep the backlink replay intact, replacing the supplied user answer."""
from pathlib import Path

def edit(s,a,b,t):
    i=s.index(a)
    return s[:i]+t+s[s.index(b,i):]

d=Path('work/backlink_driver.rs').read_text()
d=edit(d,'use consumer::','use node115_', '''use consumer::{SpotChecked,users::{Users,UserRow}};
''').replace('SpotAdmission<Query>', 'SpotAdmission<Users>')
d=edit(d,'        let query =','        use consumer::market_flags', '''        let head=case[225];
        let count=case[242];
        let user_keys=(0..count).map(|i| {
            let mut key=[3;20];
            key[19]=2*i+2;
            key
        });
        let query=if head>=8 {
            Users::Tree(user_keys.collect())
        } else {
            let mut ring=VecDeque::with_capacity(8);
            for _ in 0..head {
                ring.push_back(UserRow{identity:[0;20],opaque:[0;188]});
                ring.pop_front();
            }
            ring.extend(user_keys.map(|identity|UserRow{identity,opaque:[0xaa;188]}));
            assert_eq!(ring.as_slices().0.len(),count.min(8-head) as usize);
            Users::Ring(ring)
        };
''').replace('let key=[0,41,u64::MAX][case[242] as usize];','let key=41;').replace('record.extend(query.1.into_inner());','')
Path('work/users_driver.rs').write_text(d)

s=Path('work/backlink.py').read_text().replace('backlink-driver','users-driver')
s=s.replace('rig.real_extra.update((', 'rig.real_extra.update((0x57f8ff0,')
s=edit(s,'        trace.append(20)','    if pc==0x5af1d54:', '''    if pc in (0x5af1c83,0x57f9032,0x57f90d1,0x57f90fe,0x57f916e,0x57f919c):
        assert m.regs[x.RDX]==20
        a,b=(mem.bytes_at(m.regs[r],20) for r in (x.RDI,x.RSI))
        assert identity in (a,b)
        m.regs[x.RAX]=((a>b)-(a<b))&0xffffffff
        return ins.next
    if pc==0x5af1ce9:
        assert (m.regs[x.RAX],m.regs[x.RDX])==(int(identity not in user_keys),sum(k<identity for k in user_keys)),(j,m.regs[x.RAX],m.regs[x.RDX],identity,user_keys)
''')
s=s.replace('    key=[0,41,2**64-1][choice]', '''    key=41
    user_keys[:]=[bytes([3])*19+bytes([2*i+2]) for i in range(choice)]
    table,addr=state+0x1588,state+0xa000
    if mode<8:
        mem.put_bytes(table,pack('<4Q',8,addr,mode,len(user_keys)))
        for i,k in enumerate(user_keys):
            mem.put_bytes(addr+208*((mode+i)%8),k+bytes([0xaa])*188)
    else:
        def node(ptr,items):
            mem.write(ptr+0x8ce,2,len(items))
            mem.put_bytes(ptr+0x7f0,b"".join(items))
        mem.put_bytes(table,pack('<4Q',2**63,addr if user_keys else 0,int(mode==9),len(user_keys)))
        if mode==9:
            node(addr,user_keys[5:6])
            for i,items in enumerate([user_keys[:5],user_keys[6:]]):
                child=addr+4096*(1+i)
                mem.write(addr+0x8d0+8*i,8,child)
                node(child,items)
        elif user_keys:
            node(addr,user_keys)''')
s=edit(s,'    for index,side','            row=bytearray','''    for mode,tail,route in product(range(10),range(26),[0,5]):
        for choice in ([11] if mode==9 else [0,1,5,8]):
            side=index=tail%2
            asset=100000230+side
            kind=2
            restriction=0
            hi=8
            present=1
''')
s=s.replace('bytes([3])*20,8,14,8,mode','bytes([3])*19+bytes([tail]),8,14,8,mode')
s=s.replace('products=Counter()', 'user_keys=[]\nproducts=Counter()')
s=edit(s,'assert set(classes)','    mutant=check_output', '''assert set(classes)=={2}
assert {0x5af1c83,0x5af1ccb,0x5af1d32,0x57f9032,0x57f90d1,0x57f916e,0x57f91cc}<=visited
assert stats[2,"1d00"]==sum(c[-2] for c in cases)//26
for label in ['last key byte','first key byte']:
    modified=bytearray(payload)
    for j,case in enumerate(cases):
        modified[160+244*j+(221 if label.startswith('last') else 202)]^=1
''')
s=s.replace('0x3c09af0<=pc<0x3c09c8a','0x57f8ff0<=pc<0x57f91cd')
Path('work/users.py').write_text(s)
