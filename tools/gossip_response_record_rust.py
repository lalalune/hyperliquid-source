#!/usr/bin/env python3
"""Build real Rust composition and compare frozen Node115 scalar-record prefix-state cases."""
import argparse, hashlib, importlib.util, json, os, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
C=ROOT/'src/node115-gossip-response-record'
D=ROOT/'research/imported/node115-reader-45e91f8499f1a78460407d235f580c1625f44d1a'
import gossip_response_record as oracle
import tempfile


def _atomic_write_text(path, data, **kwargs):
    """Write text via a same-directory temp file + os.replace.

    Path.write_text truncates the destination in place first, so a crash,
    kill or disk-full mid-write destroys the previous evidence file and
    leaves a partial one behind. This keeps the old file intact until the
    new content is complete, then swaps it in atomically.
    """
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", **kwargs) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)


def _atomic_write_bytes(path, data):
    """Bytes twin of _atomic_write_text (see its docstring)."""
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)

def digest(raw): return hashlib.sha256(raw).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--rustc',required=True,type=Path);p.add_argument('--linker',type=Path)
 p.add_argument('--output',required=True,type=Path);p.add_argument('--binary',type=Path,default=ROOT/'artifacts/node/115/hl-node')
 a=p.parse_args()
 # Validate every mutation binding, including the secondary
 # 'remaining: rest' rewrite inside the invalid-marker slice,
 # before creating the must-be-new output directory. That rewrite
 # was unchecked: a drifted spelling made the mutant identical to
 # the original, which only surfaced as 'not killed' after the
 # full o0/o3 profiles, stranding the output for every retry.
 raw=(C/'lib.rs').read_text()
 seqstart=raw.index('fn read_fields(');seqend=raw.index('\n}\n',seqstart)+3
 sequential=raw[seqstart:seqend];precharged=sequential[:sequential.index('{')+1]+'\n    reader.read_four()\n}\n'
 badstart=raw.index('found => Outcome {');badend=raw.index('\n        },',badstart)+len('\n        },')
 invalid=raw[badstart:badend]
 assert invalid.count('remaining: rest')==1,'invalid-marker mutation binding'
 mutations={
  'precharged-four':(sequential,precharged),
  'swap-first-two':('    Ok(fields)\n}','    Ok([fields[1], fields[0], fields[2], fields[3]])\n}'),
  'flag-charge-two':('charged.checked_add(1)','charged.checked_add(2)'),
  'invalid-keeps-marker':(invalid,invalid.replace('remaining: rest','remaining',1)),
  'some-marker-two':('1 => {','2 => {'),
 }
 for old,new in mutations.values(): assert raw.count(old)==1,'mutation binding'
 calls=[]
 def run(args,name,input=None,ok=True):
  print('$ '+name,flush=True)
  q=subprocess.run(list(map(str,args)),input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=ROOT,timeout=120)
  _atomic_write_bytes(a.output/(name+'.stdout'), q.stdout);_atomic_write_bytes(a.output/(name+'.stderr'), q.stderr)
  calls.append({'command':list(map(str,args)),'label':name,'exitCode':q.returncode,'stdoutSHA256':digest(q.stdout),'stderrSHA256':digest(q.stderr)})
  if ok and q.returncode: raise RuntimeError(name+': '+q.stderr.decode(errors='replace'))
  return q
 target=a.binary.read_bytes();frozen=oracle.validate(a.binary)
 rows=[line.split('\t') for line in (C/'cases.tsv').read_text().splitlines()]
 inputs=(''.join('\t'.join(r[:4])+'\n' for r in rows)).encode()
 expected=(''.join(r[4]+'\n' for r in rows)).encode()
 # Validate the binary, frozen cases and compiler before creating
 # the output directory: mkdir is exist_ok=False, so creating it
 # first would strand a partial output on any early failure and
 # make every retry fail even after the input is fixed.
 print('$ rustc-version',flush=True)
 probe=subprocess.run([str(a.rustc),'--version','--verbose'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=ROOT,timeout=120)
 if probe.returncode: raise RuntimeError('rustc-version: '+probe.stderr.decode(errors='replace'))
 a.output.mkdir(parents=True,exist_ok=False)
 _atomic_write_bytes(a.output/'rustc-version.stdout', probe.stdout);_atomic_write_bytes(a.output/'rustc-version.stderr', probe.stderr)
 calls.append({'command':[str(a.rustc),'--version','--verbose'],'label':'rustc-version','exitCode':probe.returncode,'stdoutSHA256':digest(probe.stdout),'stderrSHA256':digest(probe.stderr)})
 version=probe.stdout.decode()
 common=['--edition=2024','-Dwarnings']
 link=[] if a.linker is None else ['-Clinker='+str(a.linker),'-Clinker-flavor=ld.lld','-Clink-self-contained=yes']
 results=[]
 for opt in (0,3):
  folder=a.output/('opt'+str(opt));folder.mkdir()
  dep=folder/'libnode115_u64_reader_state.rlib';lib=folder/'libnode115_gossip_response_record.rlib'
  flags=common+['-Copt-level='+str(opt)]
  run([a.rustc,D/'lib.rs','--crate-name','node115_u64_reader_state','--crate-type=rlib',*flags,'-o',dep],f'dep-opt{opt}')
  ext=['--extern','node115_u64_reader_state='+str(dep),'-L','dependency='+str(folder)]
  run([a.rustc,C/'lib.rs','--crate-name','node115_gossip_response_record','--crate-type=rlib',*flags,*ext,'-o',lib],f'lib-opt{opt}')
  exe=folder/('probe.exe' if os.name=='nt' else 'probe')
  run([a.rustc,C/'probe.rs',*flags,*link,*ext,'--extern','node115_gossip_response_record='+str(lib),'-o',exe],f'probe-build-opt{opt}')
  output=run([exe],f'probe-opt{opt}',inputs).stdout
  if output!=expected:
   actual=output.decode().splitlines();wanted=expected.decode().splitlines()
   mismatch=[{'row':i,'input':rows[i][:4],'expected':e,'actual':v} for i,(e,v) in enumerate(zip(wanted,actual)) if e!=v]
   _atomic_write_bytes(a.output/'mismatches.json', (json.dumps(mismatch[:20],indent=2)+'\n').encode())
   raise AssertionError('frozen corpus mismatch')
  assert run([exe],f'probe-repeat-opt{opt}',inputs).stdout==output
  test=folder/'tests.exe'
  run([a.rustc,C/'lib.rs','--test',*flags,*link,*ext,'-o',test],f'test-build-opt{opt}')
  run([test,'--test-threads=1'],f'unit-tests-opt{opt}')
  repeatdir=folder/'repeat';repeatdir.mkdir();repeat=repeatdir/'libnode115_gossip_response_record.rlib'
  run([a.rustc,C/'lib.rs','--crate-name','node115_gossip_response_record','--crate-type=rlib',*flags,*ext,'-o',repeat],f'lib-repeat-opt{opt}')
  assert lib.read_bytes()==repeat.read_bytes(),'nonreproducible library'
  results.append({'optLevel':opt,'caseCount':len(rows),'matching':True,'repeatEqual':True,'libraryRepeatBytesEqual':True,'unitTests':7,'outputSHA256':digest(output),'librarySHA256':digest(lib.read_bytes())})
 # Compile mutations only in ignored output storage. Never alter licensed input.
 mutants=[];folder=a.output/'opt0'
 dep=folder/'libnode115_u64_reader_state.rlib'
 ext=['--extern','node115_u64_reader_state='+str(dep),'-L','dependency='+str(folder)]
 for label,(old,new) in mutations.items():
  assert raw.count(old)==1
  f=a.output/(label+'.rs');_atomic_write_bytes(f, raw.replace(old,new).encode());lib=a.output/('lib'+label.replace('-','_')+'.rlib')
  run([a.rustc,f,'--crate-name','node115_gossip_response_record','--crate-type=rlib',*common,*ext,'-o',lib],'mutant-lib-'+label)
  exe=a.output/(label+'.exe')
  run([a.rustc,C/'probe.rs',*common,*link,*ext,'--extern','node115_gossip_response_record='+str(lib),'-o',exe],'mutant-probe-'+label)
  actual=run([exe],'mutant-run-'+label,inputs).stdout.decode().splitlines();wanted=expected.decode().splitlines()
  differences=[i for i,(x,y) in enumerate(zip(actual,wanted)) if x!=y]
  assert differences,label+' not killed'
  i=differences[0];mutants.append({'mutation':label,'differingRows':len(differences),'firstInput':rows[i][:4],'expected':wanted[i],'mutated':actual[i]})
 # Native-byte controls are below authentication only for corruption testing.
 # No modified image is executed, emulated, or admitted by production validation.
 controls=[];secs=oracle.sections(target)
 for label,va,value in [('flag-limit-ja',0x5aabde7,0x87),('some-marker-two',0x5aabe24,2)]:
  offset=oracle.read(target,secs,va,1)[0];changed=bytearray(target);changed[offset]=value
  try: oracle.analyze(changed)
  except ValueError: rejected=True
  else: rejected=False
  assert rejected
  params=oracle.parameters(changed);baseparams=oracle.parameters(target)
  witnesses=[]
  for mode,count,limit,source in oracle.cases():
   x=oracle.relation(source,mode,count,limit,baseparams);y=oracle.relation(source,mode,count,limit,params)
   if x!=y:
    witnesses.append({'mode':mode,'charged':count,'limit':limit,'inputHex':source.hex(),'original':x,'corrupted':y});break
  assert witnesses
  controls.append({'label':label,'imageVA':hex(va),'productionAuthenticationRejected':rejected,'witness':witnesses[0]})
 linux=[]
 if 'x86_64-unknown-linux-gnu' in run([a.rustc,'--print','target-list'],'target-list').stdout.decode():
  for opt in (0,3):
   folder=a.output/('linux-opt'+str(opt));folder.mkdir();dep=folder/'libnode115_u64_reader_state.rlib';lib=folder/'libnode115_gossip_response_record.rlib'
   flags=common+['--target','x86_64-unknown-linux-gnu','-Copt-level='+str(opt)]
   run([a.rustc,D/'lib.rs','--crate-name','node115_u64_reader_state','--crate-type=rlib',*flags,'-o',dep],f'linux-dep-opt{opt}')
   run([a.rustc,C/'lib.rs','--crate-name','node115_gossip_response_record','--crate-type=rlib',*flags,'--extern','node115_u64_reader_state='+str(dep),'-o',lib],f'linux-lib-opt{opt}')
   linux.append({'target':'x86_64-unknown-linux-gnu','optLevel':opt,'rlibSHA256':digest(lib.read_bytes()),'executed':False})
 result={'status':'PASS','target':oracle.SHA,'rustc':version,'compilerSHA256':digest(a.rustc.read_bytes()),'linkerSHA256':digest(a.linker.read_bytes()) if a.linker else None,'frozen':frozen,'sourceSHA256':digest((C/'lib.rs').read_bytes()),'dependencySHA256':digest((D/'lib.rs').read_bytes()),'dependencyCommit':'45e91f8499f1a78460407d235f580c1625f44d1a','dependencyNewReconstructionCredit':False,'profiles':results,'compiledMutants':mutants,'nativeCorruptionControls':controls,'linuxLibraryBuilds':linux,'commands':calls,'captureExecution':False,'targetMachineCodeEquivalence':'unmeasured; logical relation only, no registered byte credit'}
 _atomic_write_bytes(a.output/'RESULT.json', (json.dumps(result,indent=2)+'\n').encode());print(json.dumps({'status':'PASS','cases':len(rows),'profiles':2,'compiledMutants':len(mutants),'nativeControls':len(controls)}),flush=True)
if __name__=='__main__': main()
