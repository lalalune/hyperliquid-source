"""Negative controls change actual storage source in ignored work/, never the target."""
import subprocess
from pathlib import Path
p=Path(__file__).resolve().parent
out=Path('work/worker06/index-candidates').resolve()
source=Path('src/node115-db/src/block_reader/index_value.rs').read_text()
cases=[
 ('null-and','self.previous.offset != 0 || self.previous.size != 0','self.previous.offset != 0 && self.previous.size != 0'),
 ('stale-state','self.previous = handle;','if handle.offset != 0 || handle.size != 0 { self.previous = handle; }'),
 ('no-state','self.previous = handle;',''),
 ('prefix-inverted','shared_key_bytes != 0','shared_key_bytes == 0'),
 ('force-delta','self.delta_enabled && shared_key_bytes != 0','shared_key_bytes != 0'),
 ('drop-first-key','self.include_first_key.then_some(first_key)','None'),
]
harness=(p/'checks.rs').read_text()
for name,old,new in cases:
 assert source.count(old)==1
 mutant=out/(name+'.rs'); mutant.write_text(source.replace(old,new))
 test=out/(name+'-checks.rs')
 test.write_text(harness.replace('../../../src/node115-db/src/block_reader/index_value.rs',str(mutant)))
 exe=out/name
 subprocess.run(['rustc','--edition=2024','--test','--crate-name','mutant_checks',str(test),'--extern','node115_block_handle_codec='+str(out/'libnode115_block_handle_codec.rlib'),'-o',str(exe)],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 r=subprocess.run([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
 (out/(name+'.log')).write_text(r.stdout)
 assert r.returncode != 0, name
 print('PASS rejected implementation mutant:',name)
