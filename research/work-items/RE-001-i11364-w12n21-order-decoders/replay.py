#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline source rebuild and full-function unwind binding. Run at repository root."""
import collections, copy, hashlib, json, os, pathlib, shutil, subprocess, sys, re
P = pathlib.Path(__file__).resolve().parent
ROOT = pathlib.Path.cwd()
INPUTS = json.loads((P/'inputs.json').read_text(encoding="utf-8"))
RECORDS = json.loads((P/'focused-records.json').read_text(encoding="utf-8"))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = pathlib.Path('research/work-items/RE-008-fam-a-order-decoders/state')
def digest(b): return hashlib.sha256(b).hexdigest()
def require(ok, why):
    if not ok: raise ValueError(why)
def encode(x):
    if isinstance(x, bytes): return x.hex()
    if isinstance(x, dict): return {k:encode(v) for k,v in x.items()}
    if isinstance(x, (list,tuple)): return [encode(v) for v in x]
    return x

def compare(directory, target, u):
    wanted = collections.defaultdict(list)
    for r in RECORDS['records']:
        require(target.fdes[r['start']]['end']==r['end'], 'target boundary')
        body=target.body(r['start'],r['end']-r['start'])
        require(digest(body)==r['target_body_sha256'], 'target body')
        wanted[len(body)].append(r)
    found={}; controls=collections.Counter()
    for path in sorted(directory.glob('*fam_a_decode_bin*.rcgu.o.rcgu.o')):
        obj=u.Object(path.read_bytes())
        for names,section,offset,size in obj.functions():
            if size not in wanted: continue
            body,fields=obj.body(section,offset,size)
            for r in wanted[size]:
                # Source symbol ownership is restricted to the record or its documented wrapper.
                kind=r['record']; allowed=[kind]+(['BookOrders'] if kind=='Slab' else [])
                if not any(k in n for k in allowed for n in names): continue
                original=target.body(r['start'],size)
                if not u.same_code(body,fields,original): continue
                have=obj.frame(section,offset); want=target.frame(r['start'])
                require(have is not None, 'compiled FDE missing')
                status=u.cause(have,want)
                require(status in ('equal','padding'), 'unwind mismatch '+hex(r['start'])+': '+status)
                masked={i for a,n in fields for i in range(a,a+n)}
                literal=next(i for i in range(size) if i not in masked)
                mutant=bytearray(body); mutant[literal]^=1
                require(not u.same_code(mutant,fields,original), 'code corruption accepted')
                require(not u.same_code(body[:-1],fields,original), 'truncated body accepted')
                require(not u.same_code(body,fields,target.body(r['start']+1,size)), 'shifted boundary accepted')
                for field in ('range','cfa','cie','personality','lsda','types'):
                    bad=copy.deepcopy(have)
                    if field=='range': bad[field]+=1
                    elif field in ('cfa','cie'): bad[field]=bytes([bad[field][0]^1])+bad[field][1:]
                    elif field=='personality': bad[field]='incorrect_personality'
                    elif field=='lsda': bad[field]=(bad[field] or b'')+b'\x01'
                    else: bad[field]=(('incorrect_type',),)
                    require(u.differences(bad,want), 'corrupt '+field+' accepted')
                controls['code_byte']+=1; controls['truncation']+=1; controls['boundary_shift']+=1
                controls['unwind_fields']+=6
                if have['lsda']:
                    try: u.parse_lsda(have['lsda'],0,2,lambda *_:'unused')
                    except (ValueError,IndexError): pass
                    else: raise ValueError('truncated LSDA accepted')
                    controls['truncated_lsda']+=1
                row=dict(start=hex(r['start']),end=hex(r['end']),record=kind,symbol=names[0],
                         result=status,code_sha256=digest(body),target_body_sha256=digest(original),
                         raw_equal=body==original,relocation_fields=encode(fields),literal_bytes=size-len(masked),
                         compiled=encode({k:have[k] for k in (*u.FIELDS,'sites')}),
                         target=encode({k:want[k] for k in (*u.FIELDS,'sites')}))
                old=found.get(r['start'])
                if old is None or (old['result']=='padding' and status=='equal'): found[r['start']]=row
    return dict(target_sha256=SHA,records=[found[k] for k in sorted(found)],
                unmatched=[hex(r['start']) for r in RECORDS['records'] if r['start'] not in found],
                controls=dict(controls))

def stable(result):
    """Normalize only compiler crate disambiguators in diagnostic symbol names."""
    out=copy.deepcopy(result)
    symbols=[r['symbol'] for r in out['records']]
    demangled=subprocess.check_output(['c++filt','-s','rust'],input='\n'.join(symbols)+'\n',text=True).splitlines()
    require(len(demangled)==len(symbols),'demangler output count')
    for row,raw,name in zip(out['records'],symbols,demangled):
        require(name!=raw and not name.startswith('_R'),'undemangled symbol')
        row['symbol']=re.sub(r'([A-Za-z_][A-Za-z_0-9]*)\[[0-9a-f]{1,16}\](?=::)',r'\1',name)
    return out

def run_one(u):
    target=u.load_target()
    env=dict(os.environ,CARGO_TARGET_DIR=str(ROOT/'build'),RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0',CARGO_NET_OFFLINE='true')
    cmd=['cargo','+1.95.0','build','--release','--offline','--locked','--target','x86_64-unknown-linux-gnu','-j','1']
    with (ROOT/'build.log').open('w') as log:
        proc=subprocess.run(cmd,cwd=ROOT/SOURCE,env=env,stdout=log,stderr=subprocess.STDOUT)
    if proc.returncode:
        log=(ROOT/'build.log').read_text(encoding="utf-8")
        undefined=set(re.findall(r'undefined symbol: (\w+)',log))
        expected={'_rjem_malloc','_rjem_calloc','_rjem_mallocx','_rjem_rallocx','_rjem_realloc','_rjem_sdallocx'}
        require(proc.returncode==101 and undefined==expected and 'error[E' not in log,
                'unexpected build failure; inspect '+str(ROOT/'build.log'))
        require('error: linking with `cc` failed' in log,'missing expected link failure')
    result=compare(ROOT/'build/x86_64-unknown-linux-gnu/release/deps',target,u)
    require(result['records'],'no bindings')
    result['link_exit_code']=proc.returncode
    expected=P/'measurements.json'
    if expected.exists(): require(json.loads(expected.read_text(encoding="utf-8"))==stable(result),'committed measurements differ')
    (ROOT/'result.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    print(len(result['records']),'bindings; corruption controls passed',flush=True)

def main():
    for name,sha in INPUTS.items(): require(digest((ROOT/name).read_bytes())==sha,'input drift: '+name)
    require(RECORDS['target_sha256']==SHA,'focused target identity')
    sys.path.insert(0,str(ROOT/'tools')); import unwind_compare_115 as u
    if os.environ.get('W21_ISOLATED')=='1':
        run_one(u); return
    work=ROOT/'work/RE-001-i11364-w12n21-order-decoders'; work.mkdir(parents=True,exist_ok=True)
    results=[]
    for label in ('short','different-absolute-path/isolated'):
        base=work/label; base.mkdir(parents=True,exist_ok=True)
        for name in list(INPUTS)+[u.TARGET]:
            dst=base/name; dst.parent.mkdir(parents=True,exist_ok=True); shutil.copyfile(ROOT/name,dst)
        local=base/P.relative_to(ROOT); shutil.copytree(P,local,dirs_exist_ok=True)
        subprocess.run([sys.executable,str(local/'replay.py')],cwd=base,
                       env=dict(os.environ,W21_ISOLATED='1'),check=True)
        results.append(json.loads((base/'result.json').read_text(encoding="utf-8")))
        print(label,'isolated replay passed',flush=True)
    require(stable(results[0])==stable(results[1]), 'absolute-path replay differs outside crate disambiguators')
    (work/'result.json').write_text(json.dumps(stable(results[0]),indent=2)+'\n', encoding="utf-8")
    (work/'symbols.json').write_text(json.dumps([[{'start':r['start'],'symbol':r['symbol']} for r in result['records']] for result in results],indent=2)+'\n', encoding="utf-8")
    print('PASS: two isolated source builds, byte/FDE/LSDA comparisons and corruption controls; diagnostic crate hashes normalized')
if __name__=='__main__': main()
