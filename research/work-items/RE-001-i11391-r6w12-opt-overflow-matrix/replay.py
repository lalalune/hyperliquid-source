#!/usr/bin/env python3
"""Offline static differential codegen study. Run from repo root; --write records results."""
import io, json, os, re, subprocess, sys, hashlib, platform
import elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__ as capstone_version
from pathlib import Path
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
os.chdir(ROOT)
WORK = Path('work/r6w12/matrix')
WORK.mkdir(parents=True, exist_ok=True)
TARGET = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = Path('src/node-runtime/vendor/zmij-1.0.23')
SEED = Path('research/work-items/RE-002-node115-vendor-overflow-census/census.json')
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args): return subprocess.check_output([str(x) for x in args])
image = TARGET.read_bytes()
assert sha(image) == SHA
elf = ELFFile(io.BytesIO(image))
def va(start, length):
    for s in elf.iter_segments():
        if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= start and start + length <= s['p_vaddr'] + s['p_filesz']:
            off = s['p_offset'] + start - s['p_vaddr']
            return image[off:off+length]
    raise ValueError(hex(start))
seeds = [r for r in json.loads(SEED.read_text(encoding="utf-8"))['records'] if r['crate'] == 'zmij']
assert len(seeds) == 2
frames = run(['readelf', '-wf', TARGET]).decode()
for r in seeds:
    assert re.search(r'pc=0*'+format(r['start'],'x')+r'\.\.0*'+format(r['end'],'x')+r'\b', frames)
    assert sha(va(r['start'],r['end']-r['start'])) == r['target_body_sha256']

def bodies(lib):
    found = []
    for member in run(['ar','t',lib]).decode().splitlines():
        if not member.endswith('.o'): continue
        e = ELFFile(io.BytesIO(run(['ar','p',lib,member])))
        st = e.get_section_by_name('.symtab')
        for sym in st.iter_symbols():
            if '4zmij10to_decimal' not in sym.name or sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']: continue
            idx, base, size = sym['st_shndx'], sym['st_value'], sym['st_size']
            b = e.get_section(idx).data()[base:base+size]
            rels = []
            for s in e.iter_sections():
                if s['sh_type'] != 'SHT_RELA' or s['sh_info'] != idx: continue
                syms = e.get_section(s['sh_link'])
                for rel in s.iter_relocations():
                    o = rel['r_offset'] - base
                    if 0 <= o < size:
                        assert rel['r_info_type'] in (2,4,9,41,42)
                        rels.append(dict(offset=o,width=4,kind=rel['r_info_type'],symbol=syms.get_symbol(rel['r_info_sym']).name,addend=rel['r_addend']))
            found.append(dict(symbol=sym.name,body=b,relocations=rels))
    return sorted(found,key=lambda x:x['symbol'])

rows=[]
raw=[]
settings = [(o,c,'default',False) for o in ('0','1','2','3','s','z') for c in ('yes','no')]
settings += [('3','yes','off',False),('s','yes','default',True),('z','yes','default',True)]
for opt, checks, lto, size_cfg in settings:
    out=WORK / f'libzmij-o{opt}-{checks}-{lto}-{size_cfg}.rlib'
    cmd=['rustc',str(SOURCE/'src/lib.rs'),'--crate-name','zmij','--crate-type','rlib','--edition=2021','--target','x86_64-unknown-linux-gnu','-C',f'opt-level={opt}','-C',f'overflow-checks={checks}','-C','debug-assertions=no','-C','codegen-units=16','-C','panic=unwind','-C','target-cpu=x86-64','-C','relocation-model=pic','-C','embed-bitcode=no','-o',str(out)]
    if lto == 'off': cmd += ['-C','lto=off']
    if size_cfg: cmd += ['--cfg','opt_level="s"']
    p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert p.returncode == 0,p.stderr.decode()
    candidates=bodies(out)
    comparisons=[]
    for c in candidates:
        b=c['body']; mask={i for r in c['relocations'] for i in range(r['offset'],r['offset']+r['width'])}
        assert all(0<=i<len(b) for i in mask)
        metrics=[]
        for seed in seeds:
            t=va(seed['start'],seed['end']-seed['start'])
            equal_extent=len(b)==len(t)
            diffs=[i for i in range(len(b)) if i not in mask and b[i]!=t[i]] if equal_extent else None
            metrics.append(dict(target_start=hex(seed['start']),target_length=len(t),raw_equal=b==t,equal_extent=equal_extent,unmasked_mismatches=diffs,relocation_mask_equal=equal_extent and not diffs))
        comparisons.append(dict(symbol=c['symbol'],length=len(b),sha256=sha(b),relocations=c['relocations'],unmasked_bytes=len(b)-len(mask),targets=metrics))
        raw.append(dict(opt=opt,overflow_checks=checks,lto=lto,size_cfg=size_cfg,symbol=c['symbol'],hex=b.hex()))
    rows.append(dict(opt=opt,overflow_checks=checks,lto=lto,size_cfg=size_cfg,command=cmd,compiler_stderr=p.stderr.decode(),functions=comparisons))
    print(opt,checks,lto,size_cfg,[(c['length'],[m['target_start'] for m in c['targets'] if m['relocation_mask_equal']]) for c in comparisons],flush=True)
inputs={str(p):sha(p.read_bytes()) for p in sorted(SOURCE.rglob('*')) if p.is_file() and (p.suffix=='.rs' or p.name in ('Cargo.toml','LICENSE-MIT'))}
result=dict(schema_version=1,target_sha256=SHA,seed_sha256=sha(SEED.read_bytes()),source_inputs=inputs,tools=dict(python=platform.python_version(),pyelftools=elftools.__version__,capstone=capstone_version,rustc=run(['rustc','-Vv']).decode(),readelf=run(['readelf','--version']).decode().splitlines()[0],ar=run(['ar','--version']).decode().splitlines()[0]),target_windows=[dict(start=hex(r['start']),end=hex(r['end']),sha256=r['target_body_sha256'],hex=va(r['start'],r['end']-r['start']).hex()) for r in seeds],matrix=rows)
# Attack the exact masked comparator without changing any captured file.
controls=[]
for row in rows:
    for f in row['functions']:
        for m in f['targets']:
            if not m['relocation_mask_equal']: continue
            r=next(x for x in raw if all(x[k]==row[k] for k in ('opt','overflow_checks','lto','size_cfg')) and x['symbol']==f['symbol'])
            b=bytes.fromhex(r['hex']); t=va(int(m['target_start'],16),len(b))
            mask={i for rel in f['relocations'] for i in range(rel['offset'],rel['offset']+4)}
            def matches(x): return len(x)==len(t) and all(x[i]==t[i] for i in range(len(t)) if i not in mask)
            rejected=0
            for i in range(len(b)):
                if i in mask: continue
                for bit in range(8):
                    changed=bytearray(b); changed[i]^=1<<bit
                    assert not matches(changed)
                    rejected+=1
            assert not matches(b[:-1]) and not matches(b+b'\0')
            controls.append(dict(target_start=m['target_start'],single_bit_mutations_rejected=rejected,truncation_rejected=True,extension_rejected=True,masked_bytes_not_validated=len(mask)))
assert len(controls)==2, 'Expected exactly two matches in all controls'
result['corruption_controls']=controls
# Compact raw disassembly for the two target windows and their matching candidates.
cs=Cs(CS_ARCH_X86,CS_MODE_64)
lines=[]
for t in result['target_windows']:
    lines.append('TARGET '+t['start'])
    lines += [f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in cs.disasm(bytes.fromhex(t['hex']),int(t['start'],16))]
for r in raw:
    if r['opt']=='3' and r['overflow_checks']=='yes' and r['lto']=='default':
        lines.append('SOURCE '+r['symbol'])
        lines += [f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in cs.disasm(bytes.fromhex(r['hex']),0)]
text='\n'.join(lines)+'\n'
if '--write' in sys.argv: (HERE/'matched-disassembly.txt').write_text(text, encoding="utf-8")
else: assert (HERE/'matched-disassembly.txt').read_text(encoding="utf-8")==text
for name,data in [('measurements.json',result),('raw-bodies.json',raw)]:
    text=json.dumps(data,indent=2)+'\n'
    if '--write' in sys.argv: (HERE/name).write_text(text, encoding="utf-8")
    else: assert (HERE/name).read_text(encoding="utf-8")==text, name+' drift'
