"""Compare target report/no-report decisions, all Peers responses and one hourly stream."""
import random
import struct
import subprocess
import tempfile
from datetime import datetime
from child import HERE, Report, x, require
from check_files import timestamp
from byte_progress import digest

MAX = (1<<64)-1
COUNTS = [0,1,2,250,251,252,255,256,65535,65536,(1<<32)-1,1<<32,1<<63,MAX-1,MAX]


def sequences():
    yield 'ring', []
    yield 'tree', []
    yield 'ring', [(bytes([1,10,100,255]),1,MAX)]
    yield 'tree', [(bytes([1,10,100,255]),1,MAX)]
    rng = random.Random(115)
    for n in (1,2,3,10,11,12,15,31,32,33,48,63,64,65,81,127):
        keys = sorted(rng.sample(range(1<<32),n))
        a = [(k.to_bytes(4,'big'),i%2,COUNTS[i%len(COUNTS)]) for i,k in enumerate(keys)]
        kind = 'wrapped' if n<=64 else 'tree'
        yield kind,a
        yield 'tree',a
        yield kind,a
        for i in sorted({0,n//2,n-1}):
            ip,flag,count = a[i]
            for change in ((ip,1-flag,count), (ip,flag,count^(1<<63)),
                           ((int.from_bytes(ip,'big')+1).to_bytes(4,'big'),flag,count)):
                altered = a[:i]+[change]+a[i+1:]
                require(altered==sorted(altered),'input order')
                yield 'tree', altered
                yield kind, a
    yield 'tree', []
    yield 'wrapped', []


def schedule():
    old = None
    for i, new in enumerate(sequences()):
        ns = [0,1,1000,1000000,999999999,1000000000,1999999999][i%7]
        time = timestamp(datetime(2016,12,31,23,i%60,59),ns)
        yield old,new,time
        if old is None or old[1] != new[1]:
            old = new


def args(new,time):
    return ' '.join([time[0]]+['.'.join(map(str,ip))+f',{flag},{count}'
                               for ip,flag,count in new[1]])


def control_cases(im, rows):
    # These changes affect the timer, cache, each iterator, framing and both wire routes.
    edits = {0x5a62104:(62,63),0x5a61f16:(132,133),0x5a61f2b:(132,133),
             0x4e06b47:(24,16),0x4e56e42:(133,132),0x4e56e4a:(8,9),
             0x4e56e56:(8,32),0x4e572a6:(132,133),0x5a61ff4:(18,17),
             0x50e7f8e:(10,13),0x50458d3:(24,16),0x50458dc:(8,0),
             0x4fac98a:(8,0),0x5079d8d:(116,84),0x50a2af8:(1,3),
             0x5aaa689:(16,8),0x5aaa6a2:(8,16),0x52006e8:(8,0),0x5200705:(0,8),
             0x4fac35d:(113,112),0x5aaa868:(129,128),0x5a620f7:(16,0),0x5a62138:(3,2)}
    changes = {}
    for pc,(a,b) in edits.items():
        require(im.blob[im.offset(pc)]==a, f'control byte {pc:#x}')
        m = Report(im,{pc:b})
        m.step_limit = 75000
        for i,(case,expect) in enumerate(rows):
            reason = 'difference'
            try:
                actual = (*m.sample(*case),m.wire(case[1]))
                if actual==expect:
                    continue
            except (ValueError,x.Halt) as error:
                reason = str(error)
            changes[hex(pc)] = dict(before=a,after=b,case=i,reason=reason)
            break
        require(hex(pc) in changes, f'undetected mutation {pc:#x}')
    return changes


def replay(im, executables):
    m = Report(im)
    rows, inputs = [], []
    lines = ['input\told_kind\tfresh_kind\treport\treply_hex\tline_hex']
    results, log = bytearray(),bytearray()
    changes = 0
    total = 0
    for i,case in enumerate(schedule()):
        old,new,time = case
        events,line = m.sample(*case)
        body = m.wire(new)
        changed = old is None or old[1]!=new[1]
        order = ['arm','wait','wait','snapshot','unlock']
        if old is not None:
            order.append('compare')
        if changed:
            order += ['report','clock','append']
            log += line
            changes += 1
        require(events==order+['arm','wait'] and changed==(line is not None), 'event order')
        results += struct.pack('<BI',changed,len(body))+body
        total += len(new[1])
        inputs.append(args(new,time))
        lines.append('\t'.join([inputs[-1],old[0] if old else '-',new[0],str(int(changed)),
                                body.hex(),(line or b'').hex()]))
        rows.append((case,(events,line,body)))
    data = ('\n'.join(inputs)+'\n').encode()
    out = results+log
    for exe in executables:
        with tempfile.TemporaryDirectory(dir=exe.parent) as home:
            actual = subprocess.check_output([exe,home],input=data)
            if actual!=out:
                at = next((i for i,(a,b) in enumerate(zip(actual,out)) if a!=b),
                          min(len(actual),len(out)))
                raise ValueError(f'client output mismatch at {at} ({exe})')
    edits = control_cases(im,rows)
    summary = dict(cases=len(rows), entries=total, reports=changes, log_bytes=len(log),
                   wire_bytes=len(results)-5*len(rows), steps=m.steps, sites=len(m.seen),
                   mutations=len(edits), input_sha256=digest(data), output_sha256=digest(out))
    return summary, edits, '\n'.join(lines)+'\n', m
