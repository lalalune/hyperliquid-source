"""Compile and run independent Rust source mutations, never captured code."""
from pathlib import Path
import subprocess,json
ROOT=Path(__file__).resolve().parents[3]
out=ROOT/'work/w22-reducer-controls';out.mkdir(exist_ok=True)
source=(ROOT/'src/node115-orderbook/src/twap_result_reducer.rs').read_text()
tests=(ROOT/'src/node115-orderbook/tests/twap_result_reducer.rs').read_text().replace('node115_orderbook::twap::result_reducer','crate::reducer')
mutants={
 'accept_zero':('first == 0 || first > second','first > second'),
 'reject_equality':('first == 0 || first > second','first == 0 || first >= second'),
 'ignore_keys':('row.key != head.key','false'),
 'wrap_fold':('add(first, row.first, Overflow::FoldFirst, &mut report)','first.wrapping_add(row.first)'),
 'wrong_mask':('0x07fc02f9_u64','0x07fc02f8_u64'),
 'wrong_nonnegative_index':('        2\n','        0\n'),
 'skip_second_total':('totals.1 = add(totals.1, second, Overflow::TotalSecond, &mut report);','let _ = second;'),
}
results=[]
for name,patch in [('baseline',None),*mutants.items()]:
    body=source
    if patch:
        assert patch[0] in body,(name,patch[0])
        body=body.replace(*patch)
    (out/'reducer.rs').write_text(body)
    (out/'probe.rs').write_text('mod reducer;\n'+tests)
    build=subprocess.run(['rustc','+1.95.0','--edition=2024','--test',str(out/'probe.rs'),'-o',str(out/'probe')],capture_output=True,text=True)
    assert build.returncode==0,build.stderr
    run=subprocess.run([str(out/'probe')],capture_output=True,text=True)
    (out/(name+'.log')).write_text(run.stdout+run.stderr)
    assert (run.returncode==0)==(name=='baseline'),(name,run.stdout)
    results.append({'name':name,'exit':run.returncode,'patch':patch})
print(json.dumps(results,indent=2))
