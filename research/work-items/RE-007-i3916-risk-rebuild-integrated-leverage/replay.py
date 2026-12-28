#!/usr/bin/env python3
"""MIT. Rebuild integrated risk lookup; captured ELF is only read statically."""
import hashlib, importlib.util, io, json, os, struct, subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
R = P.parents[2]
os.chdir(R)
W = R/'work/worker24-integrated-leverage'
W.mkdir(parents=True, exist_ok=True)
BASE = 'b659f4b9efc79b7f76fd80ae79360d08b696bdea'
OLD = R/'research/work-items/RE-007-i3916-risk-tier-by-leverage'
spec = importlib.util.spec_from_file_location('prior', OLD/'verify.py')
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
flags = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '-C', 'opt-level=3', '-C', 'overflow-checks=on', '-C', 'codegen-units=1', '--emit=obj']
def run(cmd):
    p = subprocess.run(list(map(str,cmd)), capture_output=True, text=True)
    with (W/'commands.log').open('a') as f: f.write('$ '+' '.join(map(str,cmd))+'\n'+p.stdout+p.stderr)
    if p.returncode: raise RuntimeError(p.stdout+p.stderr)
    return p.stdout

def extract(path):
    e = ELFFile(io.BytesIO(path.read_bytes()))
    sym, = (s for s in e.get_section_by_name('.symtab').iter_symbols() if '17tier_for_leverage' in s.name and s['st_info']['type']=='STT_FUNC')
    idx = sym['st_shndx']; sec = e.get_section(idx)
    assert sym['st_value']==0 and sym['st_size']==sec.data_size
    fields = [(o,k,a,v.location(e,s) if k==2 else s.name) for o,k,a,s in v.relas(e,idx)]
    pc, = (o for o,k,a,s in v.relas(e,e.get_section_index('.eh_frame')) if s['st_shndx']==idx and (k,a,s['st_value'])==(2,0,0))
    frame = e.get_section_by_name('.eh_frame').data()
    assert struct.unpack_from('<I',frame,pc+4)[0]==sec.data_size
    return sec.data(),fields,frame[pc-8:pc+56]

(W/'commands.log').write_text('', encoding="utf-8")
version=run(['rustc','+1.95.0','-Vv'])
assert 'rustc 1.95.0 ' in version and 'host: x86_64-unknown-linux-gnu' in version
node,slots,locations,caller,node_cfi=v.target()
semantic_path=R/'research/work-items/RE-007-i3916-risk-rebuild-leverage-tier/replay.py'
spec2=importlib.util.spec_from_file_location('semantic',semantic_path)
semantic=importlib.util.module_from_spec(spec2);spec2.loader.exec_module(semantic)
cfg=semantic.validate(node)
# Preserve and rebuild the baseline source, without modifying old packets.
base_source=(semantic_path.parent/'baseline-margin-tiers.rs').read_text(encoding="utf-8")
assert v.sha(base_source.encode())=='6756aa4831d7d0bb1e6b24e341e86ce11ae09bde0492fe1fdb5bf59bec806b4b'
(W/'baseline.rs').write_text(base_source, encoding="utf-8")
run(flags+[W/'baseline.rs','-o',W/'baseline.o'])
baseline=extract(W/'baseline.o')[0]
assert len(baseline)==882
builds=[]
for n in range(2):
    obj=W/f'candidate{n}.o'
    run(flags+[P/'probe.rs','-o',obj])
    builds.append(extract(obj))
assert builds[0]==builds[1]
body,fields,frame=builds[0]
args=dict(body=body,fields=fields,source_cfi=v.cfi(frame),node=node,slots=slots,locations=locations,caller=caller,node_cfi=node_cfi)
count=v.compare(**args)
v.controls(args)
# Exercise the integrated method through the existing independent forward-fold
# oracle, including empty/deep trees, every ring head, and wide requests.
probe=R/'research/work-items/RE-007-i3916-risk-rebuild-leverage-tier/probe.rs'
run(['rustc','+1.95.0','--edition=2021','--test','-C','overflow-checks=on',probe,'-o',W/'tests'])
tests=run([W/'tests']);assert '7 passed; 0 failed' in tests
source=(R/'src/clearinghouse/src/margin_tiers.rs').read_text(encoding="utf-8")
mutants=[]
for name,old,new in [('strict','>= requested','> requested'),('truncated','>= requested','>= u32::from(requested as u8)')]:
    assert old in source
    path=W/(name+'.rs');path.write_text(source.replace(old,new), encoding="utf-8")
    test_source=probe.read_text(encoding="utf-8").replace('../../../src/clearinghouse/src/margin_tiers.rs',str(path))
    test_path=W/(name+'_tests.rs');test_path.write_text(test_source, encoding="utf-8")
    run(['rustc','+1.95.0','--edition=2021','--test',test_path,'-o',W/(name+'_tests')])
    result=subprocess.run([W/(name+'_tests')],capture_output=True,text=True)
    assert result.returncode and 'FAILED' in result.stdout
    (W/(name+'.log')).write_text(result.stdout+result.stderr, encoding="utf-8");mutants.append(name)
record=dict(target_sha256=v.SHA,base=BASE,source_sha256=v.sha(source.encode()),compiler=version.strip(),flags=flags,
            target_range=[hex(v.START),hex(v.END)],baseline_length=len(baseline),baseline_sha256=v.sha(baseline),
            source_length=len(body),source_body_sha256=v.sha(body),target_body_sha256=v.sha(node),
            raw_equal=sum(a==b for a,b in zip(body,node)),non_relocation_equal=count,
            relocations=[dict(offset=o,kind=k,addend=a,referent=s,target=hex(va)) for (o,k,a,s),(_,_,va) in zip(fields,v.FIELDS)],
            target_slots={hex(a):hex(b) for a,b in slots.items()},cfi=v.cfi(frame).hex(),
            cfg_edges=cfg,two_builds_identical=True,tests='7 passed',compiled_mutants_rejected=mutants,
            prior_comparator_controls=19,unique_coverage_increment=0)
record=json.loads(json.dumps(record))
(W/'comparison.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
(W/'compiler.hex').write_text(body.hex()+'\n', encoding="utf-8")
if (P/'comparison.json').exists(): assert json.loads((P/'comparison.json').read_text(encoding="utf-8"))==record
if (P/'compiler.hex').exists(): assert (P/'compiler.hex').read_text(encoding="utf-8")==body.hex()+'\n'
print(tests.strip())
print(json.dumps(record,indent=2))
print('PASS: integrated full function, relocations, CFI, repeated builds, 19 comparator and 2 compiled controls')
