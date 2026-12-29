#!/usr/bin/env python3
"""Offline replay from repository root; only ignored work/ receives outputs."""
import hashlib,os,subprocess,sys
from pathlib import Path
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
os.chdir(ROOT)
W=ROOT/'work/worker6/hash-annex-restore'; W.mkdir(parents=True,exist_ok=True)
env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(W/'cargo'),ANNEX_REFERENCE=str(W/'reference.txt'))
def run(args,**kw):
 print('+',' '.join(map(str,args)),flush=True)
 subprocess.run(list(map(str,args)),check=True,env=env,**kw)
run(['sha256sum','-c',P/'source-hashes.txt'])
run(['python3',P/'static.py'])
run(['rustc','--version']); run(['g++','--version']); run(['objdump','--version'])
V=ROOT/'src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb'
run(['g++','-std=c++17','-O2','-DNDEBUG','-DROCKSDB_PLATFORM_POSIX','-DROCKSDB_LIB_IO_POSIX','-ffunction-sections','-fdata-sections','-I'+str(V),'-I'+str(V/'include'),P/'reference.cc',V/'table/block_based/data_block_hash_index.cc',V/'util/hash.cc','-Wl,--gc-sections','-o',W/'reference'])
with (W/'reference.txt').open('w') as out: run([W/'reference'],stdout=out)
expected=(P/'reference.sha256').read_text(encoding="utf-8").strip()
assert hashlib.sha256((W/'reference.txt').read_bytes()).hexdigest()==expected
print('PASS unchanged public-source oracle: 84 cases, output SHA256',expected)
source=ROOT/'src/node115-db/src/block_reader/hash_index.rs'
def build(src,name,opt):
 wrapper=W/(name+'.rs')
 wrapper.write_text('#[path = '+repr(str(src)).replace("'",'"')+'] mod hash_index;\ninclude!('+repr(str(P/'checks.rs')).replace("'",'"')+');\n', encoding="utf-8")
 exe=W/name
 run(['rustc','--edition=2024','--test','-C','opt-level='+str(opt),'-C','overflow-checks=yes',wrapper,'-o',exe])
 return exe
for name,opt in [('debug',0),('optimized',3)]: run([build(source,name,opt)])
mutations=[
 ('restart_limit','restart > 253','restart > 254'),
 ('signed_tail','*byte as i8 as u32','*byte as u32'),
 ('repeated_add','self.accumulator += self.increment','self.accumulator = self.entries.len() as f64 * self.increment'),
 ('collision','*slot = 254','*slot = restart'),
 ('same_restart','} else if *slot != restart {','} else {'),
 ('seed','hash_with_seed(key, 0x18d)','hash_with_seed(key, 0x18c)'),
 ('count_endian','count.to_le_bytes()','count.to_be_bytes()'),
 ('native_cast','i32::MIN\n    };','i32::MAX\n    };'),
 ('reset','self.entries.clear();','// omitted clear'),
]
original=source.read_text(encoding="utf-8")
for name,old,new in mutations:
 assert original.count(old)==1,(name,original.count(old))
 mutant=W/(name+'_source.rs'); mutant.write_text(original.replace(old,new), encoding="utf-8")
 exe=build(mutant,name,0)
 with (W/(name+'.log')).open('w') as log:
  result=subprocess.run([str(exe)],env=env,stdout=log,stderr=subprocess.STDOUT)
 assert result.returncode==101,(name,result.returncode)
 print('PASS rejected compiled mutant:',name)
run(['cargo','test','--offline','--locked','--manifest-path','src/node115-db/Cargo.toml','-j','2','--lib','--test','sst_index_value','--test','sst_restart_block'])
print('PASS: debug + optimized reference/boundary tests, 9 compiled mutation controls, focused storage integration tests')

run(['python3',P/'compare.py'])
