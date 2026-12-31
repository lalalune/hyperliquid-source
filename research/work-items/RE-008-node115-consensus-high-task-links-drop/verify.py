"""Static exploratory comparison; never executes either compiled or captured node."""
import hashlib
import importlib.util
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('links_reader', HERE.parent / 'RE-008-node115-consensus-links-drop-bytes/rebuild.py')
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
START, END = 0x5a5ba50, 0x5a5bacb
OUT = ROOT / 'work/consensus-high-task-links'
def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(data): return hashlib.sha256(data).hexdigest()
def extract(data):
    return reader.function_and_relocations(data, (b'drop_in_place$LT$task_links_drop..TaskLinks$GT$',))
def compare(body, target, relocs):
    if len(body) != len(target):
        return {'source_length':len(body),'target_length':len(target),'extent_match':False,'credit':False}
    result=reader.byte_progress.compare(body,target,relocs)
    # Callee semantic equivalence is not established by this structural probe.
    return dict(result,extent_match=True,credit=False)
def build(name):
    assert name in ("repro-a", "repro-b")
    shutil.rmtree(OUT/name, ignore_errors=True)
    with tempfile.TemporaryDirectory(prefix='consensus-high-cargo-') as home:
        env=dict(os.environ,CARGO_HOME=home,CARGO_TARGET_DIR=str(OUT/name),RUSTFLAGS='-C link-arg=-Wl,--emit-relocs')
        subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','--manifest-path',str(HERE/'Cargo.toml')],env=env,check=True)
    return (OUT/name/'release/task-links-drop').read_bytes()
def collect(first,second):
    assert first == second, "two complete ELF builds differ"
    target=reader.target_data()
    name,va,body,relocs=extract(first)
    name2,va2,body2,relocs2=extract(second)
    assert (name,va,body,relocs)==(name2,va2,body2,relocs2),'two builds differ'
    expected=reader.va_bytes(target,START,END-START)
    fdes=reader.fde_extent(target,START)
    assert len(fdes)==1 and (fdes[0]['start'],fdes[0]['end'])==(START,END)
    callers=reader.direct_callers(target,START)
    caller_fdes=[reader.fde_extent(target,r['pc']) for r in callers]
    result=compare(body,expected,relocs)
    out=dict(target_sha256=reader.TARGET_SHA256,component='consensus',issue=3926,
       status='partial structural probe; no registered window or identity credit',
       start=START,end=END,fde=fdes,callers=callers,caller_fdes=caller_fdes,
       source_symbol=name,source_va=va,source_sha256=digest(body),source_hex=body.hex(),
       target_sha256_body=digest(expected),target_hex=expected.hex(),
       source_relocations=relocs,comparison=result,two_build_body_equal=True,
       build_elf_sha256=[digest(first),digest(second)],
       source_operand_destinations=reader.target_destinations(first,relocs,va),
       target_operand_destinations=reader.target_destinations(target,[{'offset':o} for o in [8,28,37,56,84,93,105,113,119]],START),
       source_dependencies={str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in [HERE/'src/main.rs',HERE/'Cargo.toml',HERE/'Cargo.lock',HERE/'up/src/lib.rs',HERE/'up/Cargo.toml',HERE.parent/'RE-008-node115-consensus-identity-batch-18/source/messages.rs',HERE.parent/'RE-008-node115-consensus-links-drop-bytes/rebuild.py']},
       toolchain=subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip())
    if len(body)==len(expected):
        out['decoded_target_operands']=reader.target_destinations(target,relocs,START)
        out['unmasked_differences']=[i for i,(a,b) in enumerate(zip(body,expected)) if a!=b and not any(r['offset']<=i<r['offset']+r['width'] for r in relocs)]
    return out
if __name__=='__main__':
    if '--build' in sys.argv:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            first,second=list(pool.map(build,['repro-a','repro-b']))
    else:
        first=(OUT/'repro-a/release/task-links-drop').read_bytes()
        second=(OUT/'repro-b/release/task-links-drop').read_bytes()
    record=collect(first,second)
    if '--write' in sys.argv:
        (HERE/'records.json').write_text(json.dumps(record,indent=2)+'\n')
    else:
        assert record==json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204),'record drift'
    print(json.dumps(record['comparison'],indent=2))
