"""Keep the spot-limits allocation and scale fixture. Resolve actual outcomes."""
from pathlib import Path

def edit(s, start, end, body):
    i=s.index(start)
    return s[:i]+body+s[s.index(end,i):]

f=Path('work/spot_trigger_fixture.rs').read_text()
f=f.replace('fn fixture(', "fn fixture(spot:SpotRegistry<'_>,")
f=edit(f,'        spot: SpotRegistry {','    };\nbook.scale','        spot,\n')
d=Path('work/limits_driver.rs').read_text().replace('include!("spot_trigger_fixture.rs");',f)
d=edit(d,'    fn token_class','    fn blocked_token','''    fn token_class(&self, _:u64)->u8 { panic!("supplied class") }
    fn restrict_other_classes(&self)->bool { panic!("supplied policy") }
''')
d=d.replace('chunks_exact(238)','chunks_exact(242)').replace('(rows[0][32] - 16)','case[238]')
d=d.replace('        let result = fixture(','''        let token=5+2*index as u64;
        let mut pair=[6,6];
        pair[case[239] as usize]=token;
        let outcomes=[(23,pair)].into();
        let links=match case[240] {
            0 => Default::default(),
            1 => [(token,24)].into(),
            _ => [(token,23)].into(),
        };
        let excluded=if case[240]==3 { [1,token,9].into() } else { [1,9].into() };
        let ids=[index as u64];
        let mut markets_by_token:[&[u64];8]=[&[];8];
        markets_by_token[token as usize]=&ids;
        let registry=||SpotRegistry {first_tokens:&[5,7],token_markets:&markets_by_token,
            outcomes:&outcomes,token_outcomes:&links,excluded:&excluded};
        let policy=consumer::SpotPolicy {registry:&registry(),restriction:case[241]};
        let result = fixture(registry(),''')
d=d.replace('check_limited(input, &mut heap, &query, &markets, &limits)','check_classified(input, &mut heap, &query, &markets, &limits, &policy)')
Path('work/policy_driver.rs').write_text(d)

s=Path('work/limits.py').read_text().replace('limits-driver','policy-driver')
s=edit(s,'    if pc==0x5af1d39:', '        a,b=m.regs','''    if pc==0x5af1d16:
        assert (m.regs[x.RDI],m.regs[x.RSI])==(state+0xd8,5+2*index)
    if pc==0x5af1d1c:
        classes[m.regs[x.RAX]&255]+=1
    if pc in (0x5af1ce4,0x5af1d54):
''')
s=edit(s,'        elif pc==0x5af1d16:', '        elif pc==0x5af1d54:', '')
s=s.replace('    index=rows[32]-16','')
s=s.replace('    mem.write(state+0x2a8,1,int(mode==3))','''    reg=state+0xd8
    link,outcome,node,ids=[state+i for i in (0x9100,0x9200,0x9300,0x9400)]
    mem.put_bytes(reg+8,pack('<QQ',link,int(kind!=0)))
    mem.put_bytes(link+8,pack('<QQ',token,24 if kind==1 else 23))
    mem.put_bytes(reg+0x98,pack('<QQ',outcome,1))
    mem.write(outcome+0x98,8,23)
    mem.write(outcome+0x18,8,token if side==0 else 6)
    mem.write(outcome+0x38,8,token if side==1 else 6)
    mem.put_bytes(tokens+token*344+88,pack('<QQ',ids,1))
    mem.write(ids,8,index)
    mem.put_bytes(reg+0x1b8,pack('<QQ',node,0))
    keys=[1,token,9] if kind==3 else [1,9]
    mem.write(node+98,2,len(keys))
    for j,k in enumerate(keys): mem.write(node+8+8*j,8,k)
    mem.write(state+0x2a8,1,restriction)''')
s=edit(s,'    maximum=', '    trace=[]','''    for index,side,kind,restriction,mode,present in product(range(2),range(2),range(4),[0,1,2,255],[0,1,5],range(2)):
        for asset in [10000+index,100000230+side]:
            row=bytearray(range(112))
            row[:10]=pack('<QBB',100,0xab,0)
            row[16:36]=pack('<QQI',700,5,asset)
            row[36]=row[54]=0
            yield header,bytes(row),0,0,bytes([3])*20,8,14,8,mode,3,0,8,present,10,index,side,kind,restriction
products=Counter()
classes=Counter()
cases=list(fixtures())
def encode(case):
    h,r,d,f,i,*tail=case
    return h+r+bytes([d,f])+i+bytes(tail[:8])+pack('<Q',tail[8])+bytes(tail[9:])
payload=bytes(160)+b''.join(map(encode,cases))
actual=check_output(['work/policy-driver'],input=payload)
assert len(actual)==345*len(cases)
stats=Counter()
for j,(header,rows,disabled,fail,identity,base,quote,count,mode,layout,val,hi,present,limit,index,side,kind,restriction) in enumerate(cases):
''')
s=edit(s,'assert {key[0]', 'md=capstone','''print('classes',classes)
assert set(classes)=={0,1,2}
assert {0x3c07680,0x3c07717,0x5af1d43,0x5af1d28,0x5af1d54,0x46aa5af}<=visited
for label,field,before,after in [('truthy restriction',-1,2,1),('ignore set',-2,3,2),('drop dangling',-2,1,0)]:
    modified=bytearray(payload)
    for j,case in enumerate(cases):
        if case[field]==before: modified[160+242*(j+1)+field]=after
    mutant=check_output(['work/policy-driver'],input=modified)
    changed=sum(actual[i:i+345]!=mutant[i:i+345] for i in range(0,len(actual),345))
    print(label,changed)
    assert changed
''')
s=edit(s,'        if 0x4dc0590','0x5af1ba0<=pc','        if 0x3c07600<=pc<0x3c077a0 or 0x46aa570<=pc<0x46aa753 or ')
Path('work/policy.py').write_text(s)
