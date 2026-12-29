#!/usr/bin/env python3
"""Offline static checks and authored Rust execution; never executes target code."""
import hashlib, json, os, struct, subprocess, tempfile
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
if not __debug__:
    raise SystemExit('Python -O is unsupported')
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
record = json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
binary = (ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(binary).hexdigest() == record['artifact_sha256']
md = Cs(CS_ARCH_X86, CS_MODE_64)
def decoded(raw, va):
    return [[i.address, i.mnemonic, i.op_str] for i in md.disasm(raw,va)]
fde = record['fde']; off = int(fde['fde_file_offset'],16)
raw = bytes.fromhex(fde['fde_bytes'])
assert binary[off:off+len(raw)] == raw
# .eh_frame PC-relative sdata4 start and range, independent of stored labels.
start = off+8+struct.unpack_from('<i',raw,8)[0]
assert start == int(fde['start_va'],16) == 0x1f4f020
assert start+struct.unpack_from('<I',raw,12)[0] == 0x1f4fd1e
controls = 0
for w in record['windows']:
    data = bytes.fromhex(w['hex']); actual = binary[w['offset']:w['offset']+len(data)]
    assert data == actual
    assert decoded(actual,w['va']) == w['instructions']
    # Bypass hash/byte equality: changed opcode, shortened input, shifted VA
    # must fail the retained complete instruction comparison for each window.
    for bad,va in [(b"\xcc"+actual[1:],w['va']), (actual[:w['instructions'][-1][0]-w['va']],w['va']), (actual,w['va']+1)]:
        assert decoded(bad,va) != w['instructions']; controls += 1
facts = {addr:(m,o) for w in record['windows'] for addr,m,o in w['instructions']}
assert facts[0x1f4f5ba] == ('call','0x22a8cf0')
assert facts[0x1f4f4af] == ('cmp','byte ptr [rsp + 0xe], 3')
assert facts[0x22a8dc7] == ('mov','byte ptr [rbx], 2')
print(f"authenticated #115; FDE {start:#x}..0x1f4fd1e; {len(record['windows'])} windows; {controls} static corruption controls",flush=True)
work = ROOT/'work/storage-named-replay'; work.mkdir(parents=True,exist_ok=True)
env = dict(os.environ,CARGO_TARGET_DIR=str(work/'target'),CARGO_BUILD_JOBS='2',CARGO_NET_OFFLINE='true')
def run(args, **kwargs):
    return subprocess.run(args,cwd=ROOT,env=env,check=True,**kwargs)
run(['cargo','+1.95.0','build','--offline','--locked','-j','2','--manifest-path',str(ROOT/'src/evm-rpc/Cargo.toml')])
deps = work/'target/debug/deps'
externs=[]
for name in ['evm_rpc','evm','global_constants']:
    libs=list(deps.glob('lib'+name+'-*.rlib')); assert len(libs)==1,(name,libs)
    externs += ['--extern',f'{name}={libs[0]}']
def compile_harness(source, output, optimized):
    run(['rustc','+1.95.0','--edition=2021','-C',f'opt-level={optimized}',str(source),'-L',f'dependency={deps}',*externs,'-o',str(output)])
for optimization in [0,3]:
    exe=work/f'harness-{optimization}'
    compile_harness(HERE/'harness.rs',exe,optimization); run([str(exe)])
# Independent module mutants must be killed by the exhaustive field oracle.
source=(ROOT/'src/evm-rpc/src/storage_named.rs').read_text(encoding="utf-8")
mutants=[('alias','"blockId" | "block_id"','"blockId" | "block_wrong"'),
         ('duplicate','if slot.replace(value).is_some()','if { slot.replace(value); false }'),
         ('required','index.ok_or(FieldError::MissingIndex)?','index.unwrap_or(address.unwrap())'),
         ('case','"address" =>','"Address" =>')]
for name,old,new in mutants:
    assert old in source
    mutant=work/f'mutant-{name}.rs'; mutant.write_text(source.replace(old,new), encoding="utf-8")
    harness=work/f'probe-{name}.rs'
    harness.write_text((HERE/'harness.rs').read_text(encoding="utf-8").replace('../../../src/evm-rpc/src/storage_named.rs',str(mutant)), encoding="utf-8")
    exe=work/f'control-{name}'; compile_harness(harness,exe,0)
    result=subprocess.run([str(exe)],cwd=ROOT,env=env,capture_output=True,text=True)
    assert result.returncode != 0 and 'panicked' in result.stderr,(name,result)
print('4 Rust mutation controls rejected; debug and optimized harnesses passed',flush=True)
