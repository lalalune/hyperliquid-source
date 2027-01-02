from pathlib import Path
from datetime import date
import hashlib, json, struct, subprocess

if not (__debug__):
    raise AssertionError()
elf = Path('artifacts/node/115/hl-node').read_bytes()
sha = lambda x: hashlib.sha256(x).hexdigest()
if not (sha(elf)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
delta, = struct.unpack_from('<d',elf,0x458e08)
if not (delta==6):
    raise AssertionError()
def status(pc):
    p=pc-4096
    if not (elf[p:p+3]==bytes.fromhex('66c700')):
        raise AssertionError()
    return int.from_bytes(elf[p+3:p+5],'little')
miss,hit=status(0x3be7d01),status(0x3be7df2)
print(delta,miss,hit)
zero='00'*20
a,b='aa'*20,'bb'*20
clock='1-1-1T0:0:0'
names=['user_to_main_agent','user_to_extra_agents','agent_to_user',
       'address_to_nonce_set','user_to_pending_agent_removals']
def wire(extra,pending,named):
    fields=[[[zero,{'a':a}]],extra,[[a,zero]],[[zero,[7,9]]],pending]
    return json.dumps(dict(zip(names,fields)) if named else fields,separators=(',',':'))

def after(day,sec,ns):
    carry,s=divmod(sec+int(delta),86400)
    d=date.fromordinal(day+carry)
    return f'{d.isoformat()}T{s//3600}:{s//60%60}:{s%60}.{ns%10**9:09d}'

cases=[]
answers=[]
controls=[0]*4
for k in range(20):
    other=(bytes(k)+bytes([1])+bytes(19-k)).hex()
    for day in [1,730179,730485]:
        for sec,ns in [(53,0),(54,123),(86393,999999999),(86394,0),(86399,1999999999)]:
            for name in ['', 'a\0', 'é', 'e\u0301']:
                old=[[a,clock],[b,clock]]
                rows=[[name,clock,b],['x',None,a],[name,None,a]]
                for mode in ['absent','different','new','replace']:
                    extra=[[other,rows]]
                    pending=[[other,old]]
                    if mode!='absent':
                        extra.append([zero,rows if mode!='different' else [['x',None,b]]])
                    if mode!='new':
                        pending.append([zero,old])
                    ok=mode in ('new','replace')
                    target=extra.copy()
                    future=pending.copy()
                    if ok:
                        target[-1]=[zero,rows[1:]]
                        future=[pending[0],[zero,[[b,after(day,sec,ns)]]]]
                    elif mode=='absent':
                        target.append([zero,[]])
                    for named in (False,True):
                        before=wire(extra,pending,named)
                        expected=wire(target,future,named)
                        cases.append(f'{day}\t{sec}\t{ns}\t{name}\t{before}\t{expected}\n')
                        answers.append(hit if ok else miss)
                        # Probe must reject each alternative post-state below.
                        if not named and k==0 and day==1 and sec==53 and name=='':
                            if mode=='absent':
                                controls[0]=cases[-1].replace(expected+'\n',before+'\n')
                            if mode=='replace':
                                for i,(e,p) in enumerate([
                                    ([extra[0],[zero,rows[:-1]]],future),
                                    (target,pending),
                                    (target,[pending[0],[zero,old+future[1][1]]])],1):
                                    controls[i]=cases[-1].replace(expected+'\n',wire(e,p,named)+'\n')
data=''.join(cases).encode()
out=subprocess.check_output(['work/l1-decoded'],input=data)
if not (list(map(int,out.splitlines()))==answers):
    raise AssertionError()
for case in controls:
    r=subprocess.run(['work/l1-decoded'],input=case.encode(),capture_output=True)
    if not (r.returncode!=0 and b'case 0' in r.stderr):
        raise AssertionError()
print(json.dumps(dict(cases=len(cases),hits=answers.count(hit),misses=answers.count(miss),
                      differences=0,rejected=len(controls),inputs=sha(data),outputs=sha(out))))
