"""Join the frozen account and query fixtures to the nested position writer."""
from pathlib import Path
import sys,runpy,json,struct,io,tempfile
from contextlib import redirect_stdout
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
root=here.parent
with redirect_stdout(io.StringIO()) as log:
    old=runpy.run_path(str(root/'initial-account/check.py'))
assert (root/'initial-account/offline.log').read_text(encoding="utf-8").startswith(log.getvalue())
print(*log.getvalue().splitlines()[:5],sep='\n')
base=runpy.run_path(str(root/'clearinghouse-json/check.py'))
from check import elf,src,records
keys,amount=base['keys'],base['amount']
frames=[(0x2f06b30,0x2f06d96),(0x2ec25a0,0x2ec27b4),(0x2ecabd0,0x2ecadf8),
 (0x2ec2ac0,0x2ec2c40),(0x2f061b0,0x2f063ed),(0x2ec39d0,0x2ec3bdc),
 (0x2ec2190,0x2ec2310),(0x2ede440,0x2ede5eb),(0x2ec4170,0x2ec434e),
 (0x2f071e0,0x2f07217),(0x2ec0710,0x2ec0941),(0x2f070e0,0x2f07117),
 (0x2ec9860,0x2ec99e0),(0x2f182e0,0x2f18426)]
records(frames,[(0x64e13d8,0x946dcc),(0x64e13e0,0x946ecc)],[(0x2ec9f1a,0x2ec9f1f)]+frames)
print('escape table',elf[0x946dcc:0x946edc].hex())
coin,lev,iso=keys(0x459ec0,4)+keys(0x458f18,8)+keys(0x458e00,8)
cross,value,raw,size,entry,nt,pnl,roe,liq,margin,maximum,funding=keys(0x643467,5,5,6,3,7,13,13,14,13,10,11,10)
tail=keys(0x644564,7,9,11)
def position(name,tag,div,limit,ep,lp,lanes):
    is_cross=tag%256==0
    leverage={base['kind']:cross if is_cross else iso,value:div}
    if not is_cross:leverage[raw]=lanes[0]
    return {coin:name,size:lanes[1],lev:leverage,entry:ep,nt:lanes[2],pnl:lanes[3],
        roe:lanes[4],liq:lp,margin:lanes[5],maximum:limit,funding:dict(zip(tail,lanes[6:],strict=True))}
def decode(b):
    return struct.unpack('<d',struct.pack('<Q',b))[0]
def row(data):
    code,tag,div,adj,q,nt,limit,cand=map(int,data.split(':'))
    product=int(decode(q))*900000
    used=max(0,product+(code-65-7)*50001) if tag==1 else abs(product)//div
    lanes=[decode(adj),decode(q),decode(nt),0.,0.,used/1e6,91e-6,-2e-6,33e-6]
    return position(chr(code),tag,div,limit,None,amount(decode(cand)) if cand else None,list(map(amount,lanes)))
deps=old['deps']
deps.update(initial_account=src/'initial_account.rs',node115_info_request_value=Path('src/node115-info-request-value/src/lib.rs'),
            clearinghouse_query=src/'clearinghouse_query.rs',clearinghouse_json=src/'clearinghouse_json.rs')
inputs,answers=[],[]
for tag in (0,1,2,256,257):
    name=''.join(map(chr,range(32)))+'A/"\\é🦀'
    obj=position(name,tag,2**32-1,255,'0.0','0.0',list(map(amount,[-1.,2.,3.,-4.,5.,6.,7.,8.,9.])))
    inputs.append('edge '+str(tag)+'\n')
    answers.append(json.dumps(obj,ensure_ascii=False,separators=(',',':')))
print(answers[0])
count=0
for i in range(0,len(old['inputs']),3):
    line=old['inputs'][i].split()
    if not line[12].startswith('00'):continue
    ans=old['answers'][i]
    if '[' not in ans:continue
    prefix,_,fields=ans.partition('[')
    values,rest=fields.split(']')
    time,cap,*rows=rest.split()
    inputs.append(' '.join(line)+'\n')
    result=base['body']([amount(decode(b)) for b in json.loads('['+values+']')],list(map(row,rows)),int(time))
    if rows and not count:print(result)
    count+=len(rows)
    answers.append(prefix+result)
print('query bodies',len(inputs)-5,'rows',count)
# Retain the original input construction and actual query call verbatim.
driver=(root/'clearinghouse-query/driver.rs').read_text(encoding="utf-8").split('Some(Ok(result)) =>')[0]
driver=driver.replace('let line = line.unwrap();','let line = line.unwrap(); if let Some(t)=line.strip_prefix("edge "){edge(t.parse().unwrap());continue;}')
with tempfile.TemporaryDirectory() as tmp:
    path=Path(tmp)
    (path/'driver.rs').write_text(driver+'Some(Ok(result)) => emit(result), } } }\n'+(here/'driver.rs').read_text(encoding="utf-8"), encoding="utf-8")
    base['verify'](path,src/'position_json.rs',deps,inputs,answers,[
        ('n.tag as u8','n.tag'),('if !cross','if cross'),('n.entry_price','None'),
        ('row.candidate','None'),('v[7]','v[8]'),('r.range','r.range as i8'),
        ('n.divisor','n.divisor as i32'),('04x','04X')])
