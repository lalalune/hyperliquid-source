#!/usr/bin/env python3
"""Static #115 checks plus independently compiled Rust; never executes target."""
import gzip, hashlib, io, json, os, pathlib, subprocess, sys
sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[3]
PACKET = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
BASE = '1adeb7f9141e8f00ffc700769619bc631a1c700f'
REFERENCE = '18f4691b7180dcc962889c0f3e962ed9080127b3'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

def require(value, message):
    if not value: raise ValueError(message)

def digest(data): return hashlib.sha256(data).hexdigest()
def run(args, **kw): return subprocess.check_output(args, cwd=ROOT, text=True, **kw)

# Full checker, selected completed caller arm, and upper poller handoff.
RANGES = [(0x595aff0, 0x595b1a0), (0x2af0783, 0x2af07eb),
          (0x2aec141, 0x2aec18c), (0x2aec3e9, 0x2aec3f5)]
ANCHORS = {
    0x595affb: '4889f3',           # state-version argument, not a pointer
    0x595b05d: '48f7d9',           # signed-minimum cache marker
    0x595b060: '0f80f0000000',     # bypass decoder and drop
    0x595b0d4: '400fb6d5',         # chain passed in EDX
    0x595b0e5: '31c9',             # fourth decoder argument zero
    0x595b0ec: '837c241001',       # decoder tag 1
    0x595b0f1: '7507',
    0x595b0f3: '4c8b742418',       # propagate decoder payload
    0x595b0fa: '488b442440',       # decoded version at output +0x30
    0x595b108: '4839c3',           # full-width equality
    0x595b10b: '7505',
    0x595b10d: '4531f6',           # zero result only on equality
    0x595b151: 'e8daadffff',        # cache destructor before returning
    0x595b156: '4c89f0',           # result RAX
    0x2af07aa: '4c8bb424d8240000', # copied child output +0x380
    0x2af07b2: '498b7618',         # load value from state +0x18
    0x2af07b6: '0fb67b22',         # chain selector byte
    0x2af07ba: 'ff15a86c9f03',     # relocated checker slot
    0x2af07c0: '4885c0',
    0x2af07c7: '0f8548300000',     # nonzero diverts from output transfer
    0x2af07d5: 'bab8030000',       # output copy 0x3b8 includes +0x380
}

def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    def offset(va, size):
        for s in segments:
            if s['p_vaddr'] <= va and va+size <= s['p_vaddr']+s['p_filesz']:
                return s['p_offset'] + va-s['p_vaddr']
        raise ValueError('unmapped address')
    def read(va, size):
        at = offset(va, size); return data[at:at+size]
    for va, raw in ANCHORS.items():
        require(read(va,len(bytes.fromhex(raw))).hex()==raw, f'anchor {va:#x}')
    relocs = {r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    for slot, target in [(0x64e7468,0x595aff0),(0x64e7440,0x5a6bfb0)]:
        r=relocs[slot]
        require(r['r_info_type']==8 and r['r_addend']==target, f'relocation {slot:#x}')
    # Bind the named metadata input without treating a string as a function boundary.
    r=relocs[0x64b6818]
    require(r['r_info_type']==8, 'metadata pointer relocation')
    length=int.from_bytes(read(0x64b6820,8),'little')
    require(length==13 and read(r['r_addend'],length)==b'node_metadata', 'metadata key')
    descriptor = b'#unexpected state hardfork version: \xc0\x1d, expected hardfork version: \xc0\0'
    require(read(0x431d79,len(descriptor))==descriptor, 'version mismatch descriptor')
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    windows=[]
    for lo,hi in RANGES:
        blob=read(lo,hi-lo); insns=list(md.disasm(blob,lo))
        require(sum(i.size for i in insns)==hi-lo,'decode gap')
        windows.append({'start':hex(lo),'end':hex(hi),'file_offset':hex(offset(lo,hi-lo)),
            'sha256':digest(blob),'bytes':len(blob),'instructions':len(insns),
            'disassembly':[f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in insns]})
    return windows, offset

def main():
    write = '--record' in sys.argv
    if write:
        require(run(['git','rev-parse','origin/main']).strip()==REFERENCE, 'record requires reviewed reference to remain latest fetched main')
        require(run(['git','rev-parse','HEAD']).strip()==BASE, 'record requires inspected source base')
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data)==TARGET,'target digest mismatch')
    windows, offset=inspect(data)
    _, fdes, _=fde_extents(data)
    bounds={f['start']:f['end'] for f in fdes}
    require(bounds[0x595aff0]==0x595b1a0, 'checker FDE')
    require(bounds[0x2af0660]==0x2af45e1, 'caller FDE')
    controls=[]
    for va in [0x595b060,0x595b0ec,0x595b108,0x595b10d,0x595b151,0x2af07b2,0x2af07c7]:
        damaged=bytearray(data); damaged[offset(va,1)]^=1
        try: inspect(bytes(damaged))
        except ValueError as error: controls.append({'va':hex(va),'rejected':str(error)})
        else: raise ValueError('mutation accepted')
    source_path='src/node115-abci/src/state.rs'
    source=run(['git','show',f'{BASE}:{source_path}'])
    start=source.index('#[derive(Clone, Copy, Debug, Eq, PartialEq)]', source.index('/// Hardfork version mismatch error'))
    end=source.index('\n/// Snapshot-load hardfork compatibility',start)
    equality=source[start:end]
    compared=['src/hl-node/src/main.rs','src/hl-node/src/cli.rs','src/hl-node/src/engine.rs',source_path]
    source_records=[]
    for path in compared:
        current=subprocess.check_output(['git','show',f'{BASE}:{path}'],cwd=ROOT)
        reference=subprocess.check_output(['git','show',f'{REFERENCE}:{path}'],cwd=ROOT)
        scope='whole file'
        if path=='src/hl-node/src/engine.rs':
            marker=b'    pub fn set_hardfork_height'
            require(current.split(marker)[0]==reference.split(marker)[0], 'engine startup prefix changed')
            scope='prefix before pub fn set_hardfork_height'
        elif path==source_path:
            marker=b'pub fn validate_hardfork_version('
            tail=b'\n/// Snapshot-load hardfork compatibility'
            require(current.split(marker)[1].split(tail)[0]==reference.split(marker)[1].split(tail)[0], 'equality leaf changed')
            scope='existing equality leaf unchanged; new startup helper separately compiled from reference'
        else:
            require(current==reference,f'origin/main differs: {path}')
        source_records.append({'path':path,'sha256':digest(current),'origin_main_sha256':digest(reference),
            'equal_origin_main':current==reference,'audited_scope':scope,'audited_scope_equal':True})
    latest_source=subprocess.check_output(['git','show',f'{REFERENCE}:{source_path}'],cwd=ROOT).decode()
    latest_start=latest_source.index('#[derive(Clone, Copy, Debug, Eq, PartialEq)]', latest_source.index('/// Hardfork version mismatch error'))
    latest_end=latest_source.index('\n/// Snapshot-load hardfork compatibility',latest_start)
    latest_excerpt='use std::fmt;\n'+latest_source[latest_start:latest_end]
    records={'source_base':BASE,'source_reference':REFERENCE,'latest_helper_excerpt_sha256':digest(latest_excerpt.encode()),'target_sha256':TARGET,'windows':windows,'fde_bounds':{'0x595aff0':hex(bounds[0x595aff0]),'0x2af0660':hex(bounds[0x2af0660])},
        'mutation_controls':controls,'source_comparison':source_records,'equality_excerpt_sha256':digest(equality.encode()),
        'checker_normal_return_contract':{'cache_sentinel':'0x8000000000000000','decode_error_tag':1,
        'state_version_offset':'0x18','metadata_version_output_offset':'0x30','decoder_fourth_argument':0,
        'success_return':0,'caller_nonzero_branch':'0x2af3815'},
        'equality_callsite_search':run(['git','grep','-n','validate_hardfork_version',BASE,'--','src/']).splitlines(),
        'reference_startup_callsite_search':run(['git','grep','-n','validate_startup_hardfork',REFERENCE,'--','src/']).splitlines(),
        'reference_equality_callsite_search':run(['git','grep','-n','validate_hardfork_version',REFERENCE,'--','src/']).splitlines(),
        'captured_binary_executed':False,'normalization_masks':[]}
    record_path=PACKET/'measurements.json'
    if write: record_path.write_text(json.dumps(records,indent=2)+'\n', encoding="utf-8")
    else: require(json.loads(record_path.read_text(encoding="utf-8"))==records,'measurements changed')
    scratch=ROOT/'work/w21-metadata-gate'; scratch.mkdir(parents=True,exist_ok=True)
    excerpt=scratch/'equality.rs'; excerpt.write_text(equality, encoding="utf-8")
    latest_file=scratch/'latest_startup.rs'; latest_file.write_text(latest_excerpt, encoding="utf-8")
    env=os.environ.copy(); env['W21_EQUALITY_SOURCE']=str(excerpt); env['W21_LATEST_SOURCE']=str(latest_file)
    compiler=['rustc','+1.95.0','--edition=2024','--test','-C','opt-level=2',str(PACKET/'startup.rs'),'-o',str(scratch/'startup-tests')]
    subprocess.run(compiler,cwd=ROOT,env=env,check=True)
    output=run([str(scratch/'startup-tests'),'--test-threads=1'])
    print(output,end='')
    # Counterfactual source control: suppress metadata destruction after decode.
    needle='    validate_hardfork_version(state_version, expected).map_err(StartupVersionError::Mismatch)'
    require(latest_excerpt.count(needle)==1, 'startup helper mutation site')
    mutant=scratch/'latest_mutant.rs'
    mutant.write_text(latest_excerpt.replace(needle,'    std::mem::forget(metadata);\n'+needle), encoding="utf-8")
    mutant_env=env.copy(); mutant_env['W21_LATEST_SOURCE']=str(mutant)
    mutant_compiler=compiler[:-1]+[str(scratch/'mutant-tests')]
    subprocess.run(mutant_compiler,cwd=ROOT,env=mutant_env,check=True)
    rejected=subprocess.run([str(scratch/'mutant-tests'),'--exact','latest_metadata_is_released_before_completed_handoff'],cwd=ROOT,text=True,capture_output=True)
    require(rejected.returncode==101 and 'FAILED' in rejected.stdout, 'lifetime mutation was not rejected')
    print('PASS: metadata-forget source mutation rejected by lifetime test')
    if write:
        (PACKET/'mutation-output.txt.gz').write_bytes(gzip.compress((rejected.stdout+rejected.stderr).encode(),mtime=0))
    print(f'PASS: {len(windows)} static windows; {len(controls)} rejected mutations; 4 audited source scopes agree across pinned base/reference')
    if write:
        versions={'source_commit':run(['git','rev-parse','HEAD']).strip(),'origin_main':run(['git','rev-parse','origin/main']).strip(),
            'rustc':run(['rustc','+1.95.0','--version','--verbose']),
            'python':sys.version,'capstone':__import__('capstone').__version__,
            'pyelftools':__import__('elftools').__version__,'objdump':run(['objdump','--version']).splitlines()[0],
            'rust_command':'rustc +1.95.0 --edition=2024 --test -C opt-level=2 <packet>/startup.rs -o work/w21-metadata-gate/startup-tests',
            'rust_env':'W21_EQUALITY_SOURCE=<repo>/work/w21-metadata-gate/equality.rs W21_LATEST_SOURCE=<repo>/work/w21-metadata-gate/latest_startup.rs','test_command':'work/w21-metadata-gate/startup-tests --test-threads=1'}
        (PACKET/'tools.json').write_text(json.dumps(versions,indent=2)+'\n', encoding="utf-8")
        (PACKET/'test-output.txt.gz').write_bytes(gzip.compress(output.encode(),mtime=0))
if __name__=='__main__': main()
