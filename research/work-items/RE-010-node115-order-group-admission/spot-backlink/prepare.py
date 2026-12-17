"""Extend spot-policy with the two indexes following token -> outcome."""
from pathlib import Path

def edit(s,start,end,body):
    i=s.index(start)
    return s[:i]+body+s[s.index(end,i):]

d=Path('work/policy_driver.rs').read_text()
d=edit(d,'    fn blocked_token','    fn capacity','''    fn blocked_token(&self, _:u64)->bool { panic!("supplied token answer") }
''')
d=d.replace('metadata:&SpotMetadata','admission:&consumer::SpotAdmission<Query>').replace('Result<Scaled,Error>','Result<SpotChecked,Error>')
d=d.replace('book.scale_first(input,rows,caller,&mut State,heap,metadata)','book.check_first(input,rows,caller,&mut State,heap,admission)')
d=d.replace('Handoff, Scaled, SpotMetadata','Handoff, SpotMetadata').replace('chunks_exact(242)','chunks_exact(244)')
d=edit(d,'        let policy=', '            case[202', '''        let key=[0,41,u64::MAX][case[242] as usize];
        let mode=case[243];
        let forward=match mode {
            0 => Default::default(),
            1 => [(24,key)].into(),
            _ => [(23,key)].into(),
        };
        let reverse=match mode {
            2 => Default::default(),
            3 => [(key^1,23)].into(),
            4 => [(key,24)].into(),
            _ => [(key,23)].into(),
        };
        let state=consumer::SpotAdmission {
            checks:&query,markets:&markets,limits:&limits,restriction:case[241],
            links:consumer::OutcomeLinks{forward:&forward,reverse:&reverse},
        };
        let result=fixture(registry(),&state,
''')
d=edit(d,'        match result.and_then','            Ok(SpotChecked::End)','        match result {\n')
Path('work/backlink_driver.rs').write_text(d)

s=Path('work/policy.py').read_text().replace('policy-driver','backlink-driver')
s=s.replace('rig.real_extra.update((', 'rig.real_extra.update((0x3c09af0,')
s=edit(s,'    if pc in (0x5af1ce4','    if pc==0x3c4b261:', '''    if pc==0x5af1ce4:
        assert m.regs[x.RDI]==state+0x1588 and mem.bytes_at(m.regs[x.RSI],20)==identity
        trace.append(20)
        m.regs[x.RAX]=int(mode!=1)
        return ins.next
    if pc==0x5af1d54:
        assert (m.regs[x.RDI],m.regs[x.RSI])==(state+0xd8,5+2*index)
    if pc==0x5af1d5a:
        returns[route,m.regs[x.RAX]&255]+=1
''')
s=s.replace('    mem.write(state+0x2a8', '''    key=[0,41,2**64-1][choice]
    middle,last=state+0x9500,state+0x9600
    mem.put_bytes(reg+0x50,pack('<QQ',middle,int(route!=0)))
    mem.put_bytes(middle+8,pack('<QQ',24 if route==1 else 23,key))
    mem.put_bytes(reg+0xe0,pack('<QQ',last,int(route!=2)))
    mem.write(last+112,8,key^int(route==3))
    mem.write(last+48,8,24 if route==4 else 23)
    mem.write(state+0x2a8''')
s=edit(s,'    for index,side','            row=bytearray','''    for index,side,choice,route,present,hi in product(range(2),range(2),range(3),range(6),range(2),[7,8,9]):
        for kind,restriction,mode,asset in [(0,0,0,10000+index),(2,0,0,100000230+side),
              (2,1,0,100000230+side),(3,0,0,100000230+side),(2,0,1,100000230+side)]:
''')
s=s.replace('mode,3,0,8,present','mode,3,0,hi,present').replace('side,kind,restriction\n','side,kind,restriction,choice,route\n').replace('side,kind,restriction) in','side,kind,restriction,choice,route) in')
s=s.replace('classes=Counter()', 'classes=Counter()\nreturns=Counter()')
s=edit(s,'assert {0x3c07680','    modified=bytearray', '''print("backlink returns",sorted(returns.items()))
assert {0x3c09af0,0x3c09b88,0x3c09bfc,0x3c09c49,0x3c09c53,0x5af1d5e,0x5af1d65}<=visited
assert sum(n for (r,v),n in returns.items() if v)==stats[2,'9201']>0
for label,before in [('wrong middle key',1),('absent final row',2),('wrong last key',3),('wrong backlink',4)]:
''')
s=s.replace('if case[field]==before: modified[160+242*(j+1)+field]=after','if case[-1]==before: modified[160+244*(j+1)-1]=5')
s=edit(s,'        if 0x3c07600<=pc','0x5af1ba0<=pc','        if 0x3c09af0<=pc<0x3c09c8a or ')
Path('work/backlink.py').write_text(s)
