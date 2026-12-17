"""Differential cases for the live connection map and both #115 continuations."""
from datetime import datetime
import random
import struct
import subprocess
import tempfile
from flow import Listener,x,timestamp,require,OWNER,MEMBER
from byte_progress import digest

MAX = (1<<64)-1

def cases():
    rng = random.Random(115)
    i = 0
    for n in (0,1,2,4,7,11,16,31,32,47,62,63,64,65,72,86,97,99):
        numbers = sorted(rng.sample(range(1,1<<31),n))
        ips = [(k*2).to_bytes(4,'big') for k in numbers]
        rows = [(ip,0,1+j%2) for j,ip in enumerate(ips)]
        for kind in (['ring','wrapped'] if n<=64 else [])+(['tree'] if n>=32 else []):
            keys = [b'\0'*4,b'\xff'*4]
            for idx in sorted({0,1,n//2,n-1}):
                if 0<=idx<n:
                    keys.append(ips[idx])
            if n:
                keys.append((numbers[n//2]*2-1).to_bytes(4,'big'))
            for key in keys:
                for op in ('first','repeat','pending','error','claim','release'):
                    ns = [0,1000,1000000,123456789,999999999][i%5]
                    time = timestamp(datetime(2024,2,29,14,i//60%60,i%60),ns)
                    yield op,key,time,kind,rows
                    i += 1


def invoke(m,case,site):
    op,ip,time,kind,rows = case
    m.setup(kind,rows,ip,time)
    successes = 0
    if op=='claim':
        status=m.claim()
    elif op=='release':
        status=m.run(MEMBER,{x.RDI:OWNER,x.RSI:m.key})&255
        m.events = []
        m.release()
    else:
        tag = {'first':0x44,'repeat':0x44,'pending':0x45,'error':0x34}[op]
        status,successes = m.tick(site,tag,0)
        if op=='repeat':
            status,successes = m.tick(site,tag,successes)
    events = m.events
    storage = 'tree' if m.read(0x18+m.read(OWNER,8),8)==1<<63 else 'ring'
    events.append(storage)
    length,present,body = m.snapshot()
    require(m.events==['table+','table-']*2+['snapshot','unlock'],'read locks')
    line = m.line or b''
    values = struct.pack('<BBBQQI',status,events.count('clock'),present,successes,length,len(body))
    return events,values+body,line


def verify_case(case,result):
    op,key,_,_,rows = case
    events,_,line = result
    if op in ('release','claim'):
        expected = ['table+','table-']
    else:
        expected = ['verify']
        if op!='pending':
            expected.append('drop')
        if op in ('first','repeat'):
            expected += ['output+','clock','append','output-','table+']
            if any(ip==key for ip,_,_ in rows):
                expected.append('mark')
            expected.append('table-')
            if op=='repeat':
                expected += ['verify','drop']
    promote = len(rows)==64 and op in ('claim','release') and all(ip!=key for ip,_,_ in rows)
    expected.append('tree' if promote or case[3]=='tree' else 'ring')
    require(events==expected and bool(line)==('append' in events),'event order')


def arg(case):
    op,key,time,_,rows = case
    def address(k):
        return '.'.join(map(str,k))
    return ' '.join([op,address(key),time[0]]+[f'{address(ip)},{n}' for ip,_,n in rows])


def replay(im,clients):
    m = Listener(im)
    lines = ['inputs\tkind\tsequence\tresult_hex\tlog_hex']
    args, reference = [],[]
    results,log = bytearray(),bytearray()
    entries = reports = 0
    for case in cases():
        try:
            result = invoke(m,case,0)
            verify_case(case,result)
            if case[0] not in ('claim','release'):
                require(invoke(m,case,1)==result,'handler disagreement')
        except Exception:
            print('case',len(reference),case[:4],len(case[4]),m.events)
            raise
        events,body,line = result
        entries += len(case[4])
        reports += int(bool(line))
        log += line
        results += body
        args.append(arg(case))
        lines.append('\t'.join([args[-1],case[3],','.join(events),body.hex(),line.hex()]))
        reference.append((case,result))
    inputs = ('\n'.join(args)+'\n').encode()
    output = results+log
    for client in clients:
        with tempfile.TemporaryDirectory(dir=client.parent) as home:
            actual = subprocess.check_output([client,home],input=inputs)
            if actual!=output:
                i = next((j for j,(r,s) in enumerate(zip(actual,output)) if r!=s),min(len(actual),len(output)))
                raise ValueError(f'client byte {i}: {actual[i:i+10].hex()} vs {output[i:i+10].hex()}')
    info = dict(cases=len(args),entries=entries,report_count=reports,log_bytes=len(log),
                wire_bytes=len(results)-23*len(args),input_sha256=digest(inputs),output_sha256=digest(output),
                sites=len(m.seen),steps=m.steps)
    return info,'\n'.join(lines)+'\n',reference,m

def controls(im,reference):
    edits = {0x2ad024b:(4,3),0x2ad029b:(69,68),0x2ad0305:(68,67),0x2ad0316:(117,116),
             0x2ad0345:(69,68),0x2ad4273:(4,3),0x2ad42c3:(69,68),0x2ad432d:(68,67),
             0x2ad433e:(117,116),0x2ad436d:(69,68),0x4fac4ae:(27,26),0x4fac57c:(132,133),
             0x4fac607:(115,114),0x4fac628:(8,0),0x4fac62c:(1,0),0x4fac755:(2,1),
             0x4fac756:(115,119),0x4fac8db:(148,149),0x4fb537b:(255,254),
             0x4fb5383:(119,115),0x4da6d00:(0,1),0x4da6d08:(0,1),0x4dcd07e:(63,64),
             0x50e946d:(32,24),0x4fac6dd:(48,24),0x57fb0fc:(71,66),0x57fb06c:(71,66)}
    found = {}
    for ip,(old,new) in edits.items():
        require(im.blob[im.offset(ip)]==old, f'control byte {ip:#x}')
        alt=Listener(im,{ip:new})
        alt.step_limit=90000
        site=int(0x2ad4000<ip<0x2ad5000)
        for i,(case,expect) in enumerate(reference):
            op,key,_,kind,rows = case
            if ip==0x4fac57c and kind!='tree':continue
            if ip==0x4dcd07e and len(rows)!=64:continue
            if ip==0x57fb06c and (kind!='wrapped' or len(rows)<4):continue
            why='difference'
            try:
                if invoke(alt,case,site)==expect:
                    continue
            except (ValueError,x.Halt) as exc:
                why=str(exc)
            found[hex(ip)] = dict(original=old,mutated=new,site=site,case=i,reason=why)
            break
        require(hex(ip) in found,f'missed {ip:#x}')
    return found


def boundaries(im):
    m=Listener(im)
    key = bytes([127,0,0,1])
    sample = timestamp(datetime(2024,2,29,14,30,0))
    outcomes = []
    for site in (0,1):
        for n in (0,1,MAX-1,MAX):
            for role in (0,1,2,3,4):
                for tag in (0,0x34,0x43,0x44,0x45):
                    m.setup('wrapped',[(key,0,1)],key,sample)
                    status,total=m.tick(site,tag,n,role)
                    success = tag==0x44 and role!=4
                    require(total==min(n+int(success),MAX),'saturation')
                    require(status==(0 if success or role==4 else 1 if tag==0x45 else 2),'continuation')
                    require(('mark' in m.events)==(success and n==0),'first mark')
                    require(('verify' in m.events)==(role!=4),'bypass')
                    outcomes.append([site,n,role,tag,status,total,m.events])
    return outcomes
