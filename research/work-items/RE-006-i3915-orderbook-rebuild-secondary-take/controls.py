#!/usr/bin/env python3
"""Compile only independently authored Rust; perturb source in ignored work/."""
import json,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
source=(ROOT/'src/node115-orderbook/src/twap_secondary_take.rs').read_text(encoding="utf-8")
tests=(ROOT/'src/node115-orderbook/tests/twap_secondary_take.rs').read_text(encoding="utf-8").replace('node115_orderbook::twap::secondary_take','crate::recovery')
mutants={
 'accept_absence_sentinel':('bytes[8] != 2','bytes[8] != 3'),
 'wrong_tag_offset':('bytes[8] != 2','bytes[9] != 2'),
 'never_prune_empty_user':('if orders.is_empty() {','if false {'),
 'prune_nonempty_user':('if orders.is_empty() {','if !orders.is_empty() {'),
 'skip_removal':('let result = orders.remove(&id);','let result = orders.get(&id).cloned();'),
 'wrong_key':('orders.remove(&id)','orders.remove(&id.wrapping_add(1))'),
 'ignore_secondary_hit':('return Ok(Taken::Secondary(SecondaryTaken {\n            record,\n            user,\n            id,\n            moment,\n            reason,\n        }));', 'let _ = record;'),
}
work=ROOT/'work/worker22';work.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(dir=work,prefix='secondary-controls-') as tmp:
    tmp=Path(tmp);lib=tmp/'libnode115_twap_finish.rlib'
    subprocess.run(['rustc','--edition=2024','--crate-name','node115_twap_finish','--crate-type=rlib',str(ROOT/'src/node115-twap-finish/src/lib.rs'),'-o',str(lib)],check=True,capture_output=True)
    rows=[]
    for name,change in [('positive',None),*mutants.items()]:
        s=source
        if change:
            old,new=change;assert s.count(old)==1,(name,s.count(old));s=s.replace(old,new)
        module=tmp/(name+'.rs');module.write_text(s, encoding="utf-8")
        harness=tmp/'harness.rs';harness.write_text('#[path='+json.dumps(str(module))+'] mod recovery;\n'+tests, encoding="utf-8")
        binary=tmp/name
        subprocess.run(['rustc','--edition=2024','--test',str(harness),'--extern','node115_twap_finish='+str(lib),'-o',str(binary)],check=True,capture_output=True)
        p=subprocess.run([str(binary)],capture_output=True,text=True)
        (work/(name+'.log')).write_text(p.stdout+p.stderr, encoding="utf-8")
        assert (p.returncode==0)==(change is None),(name,p.stdout,p.stderr)
        rows.append({'case':name,'exit_code':p.returncode,'outcome':'pass' if change is None else 'rejected by unchanged tests'})
    print(json.dumps(rows,indent=2))
