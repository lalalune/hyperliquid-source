#!/usr/bin/env python3
"""MIT. Offline static watcher-family unwind comparison; never executes target/probe."""
import hashlib, importlib.util, json, pathlib, subprocess, sys
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u

def need(ok, message):
    if not ok: raise ValueError(message)

def sha(b): return hashlib.sha256(b).hexdigest()
def load():
    p = ROOT / 'research/work-items/RE-009-node115-abci-line-count-watch/record.py'
    s = importlib.util.spec_from_file_location('watch', p)
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    return m

def serial(x):
    if isinstance(x, bytes): return x.hex()
    if isinstance(x, dict): return {str(k): serial(v) for k,v in x.items()}
    if isinstance(x, (tuple,list)): return [serial(v) for v in x]
    return x

def rejects(fn, label):
    try: fn()
    except (ValueError, IndexError, KeyError, __import__('struct').error): return
    raise ValueError('accepted malformed control: ' + label)

def main():
    if (HERE/'inputs.sha256').exists():
        for line in (HERE/'inputs.sha256').read_text(encoding="utf-8").splitlines():
            h,p = line.split('  ',1); need(sha((ROOT/p).read_bytes()) == h, 'input '+p)
    m=load(); m.configure()
    out=HERE/'.build'; out.mkdir(exist_ok=True)
    m.dependencies(out/'deps')
    data=(ROOT/u.TARGET).read_bytes(); need(sha(data)==u.SHA256,'target digest')
    target=u.Image(data,u.TARGET_NAMES)
    for raw in json.loads((HERE/'raw-target.json').read_text(encoding="utf-8")):
        start=int(raw['start'],16); f=target.frame(start)
        need(target.body(start,f['range']).hex()==raw['body'],'raw code')
        need(target._record_bytes(f['fde']).hex()==raw['fde'],'raw FDE')
        need(target._record_bytes(f['cie_va']).hex()==raw['cie'],'raw CIE')
        need(f['lsda_va']==raw['lsda_va'],'LSDA address')
    selected=json.loads((HERE/'selected.json').read_text(encoding="utf-8"))
    results=[]
    for variant, roles in m.VARIANTS.items():
        m.rustc(out/variant,variant,out/'deps/release/deps')
        objects=[]
        for p in sorted((out/variant).rglob('*.o')):
            try: objects.append((p,u.Object(p.read_bytes())))
            except ValueError: continue
        for role,(token,start) in roles.items():
            expected=next(r for r in selected if r['start']==start)
            native=target.body(start,expected['end']-start)
            need(sha(native)==expected['target_body_sha256'],'body digest')
            hits=[]
            for p,o in objects:
                for names,sec,off,size in o.functions():
                    if not any(token in n for n in names) or size!=len(native): continue
                    body,fields=o.body(sec,off,size)
                    mask={i for at,n in fields for i in range(at,at+n)}
                    if any(a!=b for i,(a,b) in enumerate(zip(body,native)) if i not in mask): continue
                    hits.append((p,o,names,sec,off,body,fields))
            need(hits,role+' no complete code match')
            # ThinLTO saves both pre/post objects: require a unique compared record.
            frames=[]
            for p,o,names,sec,off,body,fields in hits:
                f=o.frame(sec,off)
                if f is not None: frames.append((p,o,names,sec,off,body,fields,f))
            need(frames,role+' no FDE')
            good=[x for x in frames if u.cause(x[-1],target.frame(start)) in ('equal','padding')]
            need(good,role+' unwind mismatch '+str([u.cause(x[-1],target.frame(start)) for x in frames]))
            p,o,names,sec,off,body,fields,f=good[0]
            need(len({repr([x[-1][k] for k in u.FIELDS]) for x in good})==1,'ambiguous frames')
            # Exact relocation offsets, widths, kinds and addends from focused published records.
            need(sha(body)==expected['source_body_sha256'],'compiled body digest')
            rels=o.relocations(sec)
            for r in expected['relocations']:
                at=r['offset']; kind,sym,add=rels[off+at]
                need(kind==r['kind'] and add==r['addend'],'relocation kind/addend')
            need(fields==tuple((r['offset'],r['width']) for r in expected['relocations']),'exact fields')
            for link,r in zip(expected['links'],expected['relocations']):
                at=r['offset']; need(link['offset']==at,'link order')
                def destination(b): return start+at-r['addend']+int.from_bytes(b[at:at+4],'little',signed=True)
                need(hex(destination(native))==link['effective_va'],'exact operand')
                if 'destination' in link:
                    need(target.slots[destination(native)]==link['destination'],'GOT destination')
                bad=bytearray(native); bad[at]^=1
                need(destination(bad)!=destination(native),'operand mutation')
            mask={i for at,n in fields for i in range(at,at+n)}
            for i in range(len(body)):
                if i not in mask:
                    bad=bytearray(body); bad[i]^=1
                    need(any(a!=b for j,(a,b) in enumerate(zip(bad,native)) if j not in mask),'opcode mutation')
            tf=target.frame(start)
            for key in ('range','cfa','cie','personality','lsda','types'):
                bad=dict(f)
                bad[key]=f[key]+1 if isinstance(f[key],int) else b'corrupt' if isinstance(f[key],bytes) else 'corrupt'
                need(key in u.differences(bad,tf),'record mutation '+key)
            if f['lsda']:
                for n in range(len(f['lsda'])):
                    rejects(lambda n=n:u.parse_lsda(f['lsda'][:n],0,n,lambda *_:None),'LSDA truncation')
            results.append(dict(role=role,start=hex(start),bytes=len(native),fields=fields,
                                result=u.cause(f,tf),differences=u.differences(f,tf),
                                compiled=f,target=tf))
            print(role,hex(start),len(native),u.cause(f,tf),flush=True)
    # Zero-valued operands are instructions, never removable padding.
    for tail in (b'\0\x0e\0',b'\0\x04\0\0\0\0',b'\0\x10\0\x01\0'):
        need(u.program_end(tail)==len(tail),'zero operand boundary')
        need(u.trimmed(tail)==tail,'zero operand retained')
    for tail in (b'\0\x04\0',b'\0\x0e\x80',b'\0\x10\0\x02\0',b'\0\x17'):
        rejects(lambda tail=tail:u.program_end(tail),'CFA truncated/unknown')
    for blob in (b'\x00\xff\x01\x00', b'\xff\xff\x02\x00', b'\xff\xff\x01\x7f'):
        rejects(lambda blob=blob:u.parse_lsda(blob,0,len(blob),lambda *_:None),'LSDA encoding/extent')
    deps=out/'deps/release/deps'
    anyhow,=deps.glob('libanyhow-*.rlib')
    subprocess.run(['rustc','+1.95.0','--edition=2024','--test','-Awarnings',str(HERE/'behavior.rs'),
                    '-L','dependency='+str(deps),'--extern','anyhow='+str(anyhow),
                    '-o',str(out/'behavior-tests')],check=True)
    subprocess.run([str(out/'behavior-tests'),'--test-threads=1'],check=True)
    rejects(lambda:u.action_chain(b'\0\x7f',0,2,1),'cyclic LSDA action')
    rejects(lambda:u.strip_lsda(b'\x03\0\0\0',u.PCREL_SDATA4),'FDE augmentation width')
    result=serial(results)
    if (HERE/'results.json').exists(): need(result==json.loads((HERE/'results.json').read_text(encoding="utf-8")),'saved results')
    (out/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    print('PASS complete body/FDE/LSDA comparisons; exact operands; opcode, record, CFA and LSDA controls')
if __name__=='__main__': main()
