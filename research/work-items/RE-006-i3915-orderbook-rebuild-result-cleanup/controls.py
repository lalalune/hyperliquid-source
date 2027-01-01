#!/usr/bin/env python3
"""Compile only authored Rust; unchanged tests must reject each source mutation."""
import hashlib, json, pathlib, subprocess
ROOT=pathlib.Path(__file__).resolve().parents[3]
PACKET=pathlib.Path(__file__).resolve().parent
WORK=ROOT/'work/round8-22/cleanup-controls';WORK.mkdir(parents=True,exist_ok=True)
source=(ROOT/'src/node115-orderbook/src/twap_result_cleanup.rs').read_text()
tests=(ROOT/'src/node115-orderbook/tests/twap_result_cleanup.rs').read_text()
tests=tests.replace('use node115_orderbook::twap_result_cleanup::{Runtime, cleanup};','#[path="candidate.rs"] mod candidate;\nuse candidate::{Runtime, cleanup};')
tests=tests.replace('../../../research/work-items/RE-006-i3915-orderbook-rebuild-result-cleanup/routes.txt',str(PACKET/'routes.txt'))
(WORK/'tests.rs').write_text(tests)
cases={
 'signed-size': ('(size as i64) > 0','size != 0'),
 'niche-zero': ('0 => rt.drop_nested(root + 24)','0 => ()'),
 'box-release': ('self.rt.deallocate(self.ptr, 40, 0)','self.rt.deallocate(self.ptr, 39, 0)'),
 'scale16': ('release(rt, root, 32, 40, 4)','release(rt, root, 32, 40, 3)'),
 'nested-subtraction': ('word.checked_sub(38)','word.checked_sub(37)'),
 'optional-niche': ('size != NICHE && size != 0','size != 0'),
 'alignment-bound': ('align >= 17','align >= 16'),
 'skip-dynamic-drop': ('if function != 0 {','if function == 0 {'),
}
results=[]
for name,change in [('baseline',None),*cases.items()]:
 text=source
 if change:
  old,new=change;assert text.count(old)==1,(name,text.count(old));text=text.replace(old,new)
 (WORK/'candidate.rs').write_text(text)
 subprocess.run(['rustc','+1.95.0','--edition=2024','--test','-C','opt-level=2',str(WORK/'tests.rs'),'-o',str(WORK/'tests')],check=True,cwd=ROOT,capture_output=True)
 run=subprocess.run([str(WORK/'tests')],cwd=ROOT,capture_output=True,text=True)
 (WORK/(name+'.log')).write_text(run.stdout+run.stderr)
 assert (run.returncode==0)==(change is None),(name,run.stdout,run.stderr)
 results.append({'case':name,'exit_code':run.returncode,'source_sha256':hashlib.sha256(text.encode()).hexdigest()})
print(json.dumps(results,indent=2, sort_keys=True))
