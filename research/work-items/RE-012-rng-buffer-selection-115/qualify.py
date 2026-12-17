#!/usr/bin/env python3
"""Qualify compiled policy Rust; fixtures supply explicit external boundary data.

Harness repaired 2026-12-17. Since 4754284a1 (2026-11-26) the live crate calls
node115-rng-refill, so the original bare rustc build of src/lib.rs failed with
E0433. The harness now builds that dependency at the same opt-level and links
it with --extern. It runs twice:

1. baseline: the retained 2026-11-04 sources under baseline/ with the pinned
   probe. Their output must equal the frozen expected digest, and the six
   mutants must reproduce the witnesses recorded in qualification.json.
2. live: the current crate against the frozen oracle plus the dated correction
   in correction_20261217.py, which changes only the remaining field of rows
   that overflow after a successful seed. The baseline output must fail the
   corrected expectation on exactly those rows.

oracle.py, freeze.json, qualification.json and baseline/ are original evidence
and are never written; results go to --out only.
"""
from pathlib import Path
import argparse,hashlib,json,subprocess
import oracle
import correction_20261217 as correction
P=Path(__file__).resolve().parent;ROOT=P.parents[2]
SRC=ROOT/'src/node115-rng-buffer-selection/src/lib.rs';PROBE=SRC.with_name('probe.rs')
REFILL=ROOT/'src/node115-rng-refill/src/lib.rs'
BASELINE=P/'baseline/src/node115-rng-buffer-selection/src/lib.rs'
MUTATIONS={
 'cursor63-threshold':('if state.cursor < 64 {','if state.cursor < 63 {'),
 'signed-order-instead-of-subtraction-sign':('difference & (1_u64 << 63) == 0','(state.observed_epoch as i64) >= (epoch as i64)'),
 'fast-budget255':('state.remaining -= 256;','state.remaining -= 255;'),
 'seed-trailing-nonzero':('self.state.key_state[32..].fill(0);','self.state.key_state[32..].fill(1);'),
 'overflow-rolls-back-epoch':('self.state.observed_epoch = self.epoch;','let original_epoch = self.state.observed_epoch; self.state.observed_epoch = if self.state.base_budget < i64::MIN + 256 { original_epoch } else { self.epoch };'),
 'reseed-uses-remaining-budget':('.base_budget\n            .checked_sub(256)','.remaining\n            .checked_sub(256)'),
}
# The corrected store itself: dropping it restores the frozen oracle's behaviour.
LIVE_MUTATIONS={'seed-skips-remaining-store':('self.state.remaining = self.state.base_budget;','')}
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def lines(b):return b.decode().splitlines()
def diff_rows(a,b):
 x=lines(a);y=lines(b);need(len(x)==len(y),'row count');return [i for i,(p,q) in enumerate(zip(x,y)) if p!=q]
def main(out,rustc):
 out.mkdir(parents=True,exist_ok=False);f=json.loads((P/'freeze.json').read_text());need(not f['new_rust_exists_at_freeze'],'not pre-Rust frozen');g=oracle.freeze()
 for k,v in g.items():need(f[k]==v,'oracle freeze drift '+k)
 original=json.loads((P/'qualification.json').read_text())
 rows=list(oracle.rows());frozen=[oracle.result(r) for r in rows];fixed=[correction.correct(r,x) for r,x in zip(rows,frozen)]
 inputs=''.join(' '.join(map(str,r))+'\n' for r in rows).encode();expected=''.join(x+'\n' for x in frozen).encode();corrected=''.join(x+'\n' for x in fixed).encode()
 need(sha(expected)==f['expected_sha256'],'frozen expectation')
 changed=diff_rows(expected,corrected);need(changed==[i for i,(r,x) in enumerate(zip(rows,frozen)) if correction.affected(r,x) and r[1]!=r[2]],'correction scope')
 (out/'input.txt').write_bytes(inputs);(out/'expected.txt').write_bytes(expected);(out/'corrected.txt').write_bytes(corrected)
 def run(cmd,label,stdin=None):
  r=subprocess.run(cmd,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=ROOT);(out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr);need(r.returncode==0,'process '+label);return r.stdout
 def build(path,label,opt,refill=None):
  lib=out/('lib'+label+'.rlib');exe=out/(label+'.exe')
  search=['-L','dependency='+str(refill.parent)] if refill else [];link=['--extern','node115_rng_refill='+str(refill),*search] if refill else []
  run([rustc,'--edition=2024','--crate-name','node115_rng_buffer_selection','--crate-type=rlib','-C','opt-level='+str(opt),str(path),*link,'-o',str(lib)],label+'-lib')
  run([rustc,'--edition=2024',str(PROBE),'--extern','node115_rng_buffer_selection='+str(lib),*search,'-o',str(exe)],label+'-probe')
  return run([str(exe)],label+'-actual',inputs)
 def mutate(path,prefix,refill,want,table):
  text=path.read_text();killed=[];outputs={}
  for name,(old,new) in table.items():
   need(text.count(old)==1,'mutant selector '+name);m=out/(prefix+name+'.rs');m.write_text(text.replace(old,new));actual=outputs[name]=build(m,prefix+name,3,refill);need(actual!=want,'surviving mutant '+prefix+name)
   a=lines(actual);e=lines(want);row=diff_rows(actual,want)[0];killed.append({'name':name,'normal_exit':True,'first_case':row,'input':inputs.splitlines()[row].decode(),'actual':a[row][:300],'expected':e[row][:300]})
  return killed,outputs
 # 1. Replay the original qualification from the retained baseline sources.
 need(sha(BASELINE.read_bytes())==original['source_sha256'],'baseline source drift');need(sha(PROBE.read_bytes())==original['probe_sha256'],'probe drift')
 baseline=[]
 for opt in [0,3]:
  actual=build(BASELINE,'baseline-opt'+str(opt),opt);need(actual==expected,'baseline mismatch opt'+str(opt));need(diff_rows(actual,corrected)==changed,'correction does not separate the baseline');baseline.append({'opt_level':opt,'cases':g['cases'],'output_sha256':sha(actual)})
 need(baseline==original['builds'],'original build digests')
 baseline_mutants,_=mutate(BASELINE,'baseline-',None,expected,MUTATIONS);need(baseline_mutants==original['mutants'],'original mutant witnesses')
 # 2. Qualify the live crate, linked to the live refill crate, against oracle + correction.
 builds=[];refills={}
 for opt in [0,3]:
  d=out/('refill-opt'+str(opt));d.mkdir();refills[opt]=d/'libnode115_rng_refill.rlib'
  run([rustc,'--edition=2021','--crate-name','node115_rng_refill','--crate-type=rlib','-C','opt-level='+str(opt),str(REFILL),'-o',str(refills[opt])],'refill-opt'+str(opt))
  actual=build(SRC,'opt'+str(opt),opt,refills[opt]);need(actual==corrected,'production mismatch opt'+str(opt));builds.append({'opt_level':opt,'cases':g['cases'],'output_sha256':sha(actual),'rows_differing_from_frozen_oracle':len(diff_rows(actual,expected))})
 killed,outputs=mutate(SRC,'',refills[3],corrected,{**MUTATIONS,**LIVE_MUTATIONS})
 need(outputs['seed-skips-remaining-store']==expected,'live crate without the corrected store must equal the frozen oracle')
 result={'target_sha256':'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301','cases':g['cases'],'freeze':f,
  'harness_repair':{'date':correction.DATE,'reason':'live lib.rs uses node115_rng_refill since 4754284a1 (2026-11-26); the bare rustc build failed with E0433','dependency':'src/node115-rng-refill/src/lib.rs, edition 2021, built per opt-level and linked with --extern'},
  'baseline_replay':{'source_sha256':original['source_sha256'],'builds':baseline,'builds_equal_original':True,'mutants_equal_original':len(baseline_mutants)},
  'correction':{'date':correction.DATE,'cites':correction.CITES,'rule':correction.RULE,'rows_changed':len(changed),'first_row_changed':changed[0],'corrected_expected_sha256':sha(corrected),'baseline_rows_failing_corrected':len(changed),'live_without_store_equals_frozen_oracle':True,'target_anchors':correction.check_target(),'emulation':correction.check_emulation()},
  'builds':builds,'mutants':killed,'source_sha256':sha(SRC.read_bytes()),'refill_source_sha256':sha(REFILL.read_bytes()),'probe_sha256':sha(PROBE.read_bytes()),'captured_execution_or_emulation':False,
  'external_boundary_fixtures':original['external_boundary_fixtures'],'rustc':run([rustc,'--version'],'rustc-version').decode().strip()}
 (out/'qualification.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'cases':g['cases'],'baseline_builds':len(baseline),'baseline_mutants_equal_original':len(baseline_mutants),'rows_corrected':len(changed),'builds':len(builds),'mutants_killed':len(killed)},indent=2))
if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);ap.add_argument('--rustc',default='rustc');a=ap.parse_args();main(a.out.resolve(),a.rustc)
