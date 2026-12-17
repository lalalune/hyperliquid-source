"""Compile each wrong semantic variant and require the fixture suite to reject it."""
from pathlib import Path
import subprocess
P=Path(__file__).resolve().parent
out=Path('work/worker06/restart-encode').resolve()
source=Path('src/node115-db/src/block_reader/restart_encode.rs').read_text()
mutants=[
 ('restart-late','self.entries_since_restart >= self.restart_interval','self.entries_since_restart > self.restart_interval'),
 ('restart-offset','self.bytes.len() as u32','self.bytes.len() as u32 + 1'),
 ('third-header','if !self.delta_values {','if self.delta_values {'),
 ('absolute-only','self.delta_values && shared != 0','false'),
 ('delta-zero-prefix','self.delta_values && shared != 0','self.delta_values'),
 ('no-prefix-state','if self.share_keys {','if false {'),
 ('no-initial-restart','restarts: vec![0]','restarts: vec![]'),
 ('footer-endian','offset.to_le_bytes()','offset.to_be_bytes()'),
]
checks=(P/'checks.rs').read_text()
# Repoint all Rust modules/fixtures to repository files or this ignored mutant.
checks=checks.replace('../../../src/',str(Path('src').resolve())+'/')
checks=checks.replace('../RE-009-sst-restart-block-115/',str(P.parent/'RE-009-sst-restart-block-115')+'/')
for name,old,new in mutants:
 assert old in source, name
 mutated=out/(name+'.rs'); mutated.write_text(source.replace(old,new))
 harness=out/(name+'-checks.rs')
 index=out/(name+'-index.rs')
 index.write_text(Path('src/node115-db/src/block_reader/index_value.rs').read_text().replace('\"restart_encode.rs\"', '\"'+str(mutated)+'\"'))
 harness.write_text(checks.replace(str(Path('src/node115-db/src/block_reader/index_value.rs').resolve()),str(index)))
 binary=out/(name+'-test')
 build=subprocess.run(['rustc','--edition=2024','--crate-name','mutation','--test',str(harness),'--extern',f'node115_block_handle_codec={out}/libnode115_block_handle_codec.rlib','-o',str(binary)],capture_output=True,text=True)
 assert build.returncode==0,build.stderr
 run=subprocess.run([str(binary)],capture_output=True,text=True)
 (out/(name+'.log')).write_text(run.stdout+run.stderr)
 assert run.returncode!=0, name+' unexpectedly survived'
 print('REJECTED:',name)
print('PASS: all 8 independently compiled semantic mutants rejected')
