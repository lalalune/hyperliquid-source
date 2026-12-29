#!/usr/bin/env python3
"""Static node115 proof and offline Rust checks; never loads target as code."""
import argparse, hashlib, io, json, os, re, resource, subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / 'work/i3929-worker4/replay'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x58235d0, 0x5823744
LIB = ROOT / 'research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/harness/z_forks/bincode-fork/src/lib.rs'
SOURCE = ROOT / 'src/bincode-fork/src/octet_flag_frame.rs'

def sha(b): return hashlib.sha256(b).hexdigest()
def run(cmd, **kw):
    r = subprocess.run(list(map(str, cmd)), cwd=ROOT, capture_output=True, text=True, **kw)
    if r.returncode:
        raise RuntimeError(f'{cmd}: exit {r.returncode}\n{r.stdout}\n{r.stderr}')
    return r.stdout

def span(elf, va, n):
    for s in elf.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(hex(va))

# Anchors cover allocation size, flag predicate, constants, completion tag,
# trailing zero, and both direct varint calls; mutation controls bypass SHA guard.
ANCHORS = {
    0x58235ec: 'bf03000000', 0x5823627: '4084ed7418',
    0x582363d: 'e8eee8ffff', 0x5823655: 'e8d6e8ffff',
    0x582365f: '4883f808', 0x582367b: 'c6043000',
    0x5823697: '48c70308000000', 0x5823703: 'e808031400',
}
def anchors(body):
    for va, h in ANCHORS.items():
        b=bytes.fromhex(h); assert body[va-START:va-START+len(b)] == b, hex(va)

def static():
    data=TARGET.read_bytes(); assert sha(data)==SHA
    elf=ELFFile(io.BytesIO(data)); body=span(elf,START,END-START); anchors(body)
    rejected=0
    for va in ANCHORS:
        b=bytearray(body); b[va-START] ^= 1
        try: anchors(b)
        except AssertionError: rejected+=1
    assert rejected==len(ANCHORS)
    frames=run(['readelf','-W','--debug-dump=frames-interp',TARGET])
    fdes={int(a,16):(int(b,16),line) for line in frames.splitlines()
          if (m:=re.search(r'FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)',line))
          for a,b in [m.groups()]}
    assert fdes[START][0]==END
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    ins=list(md.disasm(body,START)); assert sum(i.size for i in ins)==len(body)
    boundaries={i.address for i in ins}; edges=[]; refs=[]
    for i in ins:
        if i.mnemonic.startswith('j') and i.operands[0].type==2:
            assert i.operands[0].imm in boundaries
            edges.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
        if i.mnemonic=='call': refs.append([hex(i.address),i.op_str])
    helper=0x5821f30
    assert fdes[helper][0]==0x58220d6
    assert sha(span(elf,helper,422))=='3e3cf35ed57b1ecfb2ee1c2dd8919cf4104c1f871d896d9788e3186cffe74df3'
    constants={hex(va):span(elf,va,4).hex() for va in [0x459e6c,0x45a05c]}
    assert list(constants.values())==['00000000','01000000']
    # Search candidate E8 bytes, then validate each against full owner FDE decode.
    text=elf.get_section_by_name('.text'); tb=text.data(); base=text['sh_addr']; calls=[]
    for m in re.finditer(b'\xe8',tb):
        off=m.start()
        if off+5>len(tb) or base+off+5+int.from_bytes(tb[off+1:off+5],'little',signed=True)!=START: continue
        addr=base+off
        owner=next(a for a,(b,_) in fdes.items() if a<=addr<b)
        end=fdes[owner][0]; decoded=list(md.disasm(span(elf,owner,end-owner),owner))
        assert sum(i.size for i in decoded)==end-owner
        call=next(i for i in decoded if i.address==addr)
        assert call.mnemonic=='call' and call.operands[0].imm==START
        previous=decoded[decoded.index(call)-1]
        assert (previous.mnemonic,previous.op_str)==('xor','edx, edx')
        calls.append(dict(site=hex(addr),owner=hex(owner),end=hex(end),fde=fdes[owner][1]))
    assert [c['site'] for c in calls]==['0x4e45573','0x4e45615']
    slots={0x64df480:0x6355830,0x64df498:0x141e264,0x64df4a0:0x635de30}
    rela={r['r_offset']:r['r_addend'] for s in elf.iter_sections() if isinstance(s,RelocationSection)
          for r in s.iter_relocations() if r['r_offset'] in slots}
    assert rela==slots
    return dict(target_sha256=SHA,range=[hex(START),hex(END)],length=len(body),body_sha256=sha(body),
                fde=fdes[START][1],instructions=len(ins),branches=edges,calls=refs,
                constant_u32=constants,caller_xrefs=calls,
                relative_slots={hex(k):hex(v) for k,v in rela.items()},
                anchor_mutations_rejected=rejected), '\n'.join(f'{i.address:x}: {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'

def compile_candidate():
    base=['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes']
    run(base+['--crate-type=rlib','--crate-name=bincode_fork','-Cembed-bitcode=yes',LIB,'-o',W/'libbincode_fork.rlib'])
    outputs=[]; metadata=[]
    for n in [1,2]:
        path=W/f'probe{n}.o'
        run(base+['--crate-type=lib','--emit=obj','--extern',f'bincode_fork={W}/libbincode_fork.rlib',P/'probe.rs','-o',path])
        e=ELFFile(io.BytesIO(path.read_bytes())); tab=e.get_section_by_name('.symtab')
        sym=next(s for s in tab.iter_symbols() if 'octet_flag_frame' in s.name and s['st_info']['type']=='STT_FUNC')
        sec=e.get_section(sym['st_shndx']); body=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
        rels=[]
        for rs in e.iter_sections():
            if isinstance(rs,RelocationSection) and rs['sh_info']==sym['st_shndx']:
                syms=e.get_section(rs['sh_link'])
                for r in rs.iter_relocations():
                    rels.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=(syms.get_symbol(r['r_info_sym']).name or e.get_section(syms.get_symbol(r['r_info_sym'])['st_shndx']).name)))
        outputs.append(body); metadata.append(rels)
    assert outputs[0]==outputs[1] and metadata[0]==metadata[1]
    target=span(ELFFile(io.BytesIO(TARGET.read_bytes())),START,END-START)
    result=dict(rustc=run(['rustc','+1.95.0','--version']).strip(),source_sha256=sha((P/'probe.rs').read_bytes()),
                compiler_body_sha256=sha(outputs[0]),source_length=len(outputs[0]),target_length=len(target),
                extent_equal=len(outputs[0])==len(target),raw_equal=outputs[0]==target,
                masks=[],relocations=metadata[0],repeated_build_equal=True)
    # Do not publish aligned metrics for unequal extents.
    if result['extent_equal']: result['raw_equal_bytes']=sum(a==b for a,b in zip(outputs[0],target))
    return result, outputs[0].hex()+'\n',run(['objdump','-dr','--disassemble='+sym.name,W/'probe1.o'])

def behavior():
    env=os.environ.copy(); env['CARGO_BUILD_JOBS']='2'; env['CARGO_TARGET_DIR']=str(W/'cargo')
    for release in [False,True]:
        cmd=['cargo','+1.95.0','build','--offline','--locked','--manifest-path','src/bincode-fork/Cargo.toml']
        if release: cmd+=['--release']
        run(cmd,env=env)
        folder=W/'cargo'/('release' if release else 'debug')
        base=['rustc','+1.95.0','--edition=2021','--extern',f'bincode_fork={folder}/libbincode_fork.rlib','-L',f'dependency={folder}/deps']
        if release: base+=['-Cpanic=abort']
        run(base+[P/'checks.rs','-o',W/'checks'])
        print(('release' if release else 'debug')+': '+run([W/'checks']).strip())
    src=SOURCE.read_text(encoding="utf-8").replace('use crate::','use bincode_fork::')
    checks=(P/'checks.rs').read_text(encoding="utf-8").replace('use bincode_fork::{octet_flag_frame,','#[path="mutant.rs"] mod octet_flag_frame;\nuse bincode_fork::{')
    (W/'mutant_checks.rs').write_text(checks, encoding="utf-8")
    mutants={
        'inverted-flag':('u32::from(flag)','u32::from(!flag)'),
        'wrong-terminator':('encoder.write_u8(0)?','encoder.write_u8(1)?'),
        'wrong-preallocation':('VecWriter::with_capacity(3)','VecWriter::with_capacity(4)'),
        'missing-terminator':('encoder.write_u8(0)?;',''),
        'wrong-first-octet':('encoder.write_u8(octet)?','encoder.write_u8(octet.wrapping_add(1))?'),
    }
    for name,(old,new) in mutants.items():
        assert src.count(old)==1
        (W/'mutant.rs').write_text(src.replace(old,new), encoding="utf-8")
        run(base+[W/'mutant_checks.rs','-o',W/'mutant_checks'])
        p=subprocess.run([W/'mutant_checks'],capture_output=True,text=True)
        assert p.returncode and 'assertion `left == right` failed' in p.stderr,name
    print(f'PASS {len(mutants)} compiled behavioral mutants rejected')

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    for name,digest in json.loads((P/'validation.json').read_text(encoding="utf-8"))['input_hashes'].items():
        assert sha((ROOT/name).read_bytes())==digest,name
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    W.mkdir(parents=True,exist_ok=True)
    observation,assembly=static();comparison,compiled,raw=compile_candidate()
    files={'observations.json':json.dumps(observation,indent=2)+'\n','comparison.json':json.dumps(comparison,indent=2)+'\n',
           'target.asm':assembly,'compiled.hex':compiled}
    for name,content in files.items():
        if args.write: (P/name).write_text(content, encoding="utf-8")
        else: assert (P/name).read_text(encoding="utf-8")==content,name
    (W/'compiled-objdump.txt').write_text(raw, encoding="utf-8")
    print('PASS static FDE/CFG/caller/RELA/data anchors and 8 byte-corruption controls')
    print('Compiler comparison: '+json.dumps(comparison))
    behavior()
