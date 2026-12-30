"""MIT. Run only rebuilt Rust with synthetic histories."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import struct
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
prior = here.parent/'active-round-pair'
with contextlib.redirect_stdout(io.StringIO()) as log:
    pair = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
out = pair['out']
node = pair['node']
print('RE-008 #3928 #115',pair['r']['DIGEST'])
source = pair['read'] + '''
impl From<[u8;20]> for Address {
    fn from(bytes: [u8;20]) -> Self { Self(bytes) }
}
'''
result = pair['build'](source)
plans = pair['compare'](result)
jem, = Path('work/i3928/model/target/release/build').glob('tikv-jemalloc-sys-*/out/lib/libjemalloc.a')
print(jem.name,pair['r']['sha'](jem.read_bytes()))
(out/'transitions.rs').write_bytes((here/'transitions.rs').read_bytes())
args = ['rustc','+1.95.0','--edition=2024','-Copt-level=3','-Coverflow-checks=yes','-L','.',
        '--extern','ty=libty.rlib','--extern','writer=libwriter.rlib','--extern','reader=libreader.rlib',
        '-L',str(jem.parent.resolve()),'-lstatic=jemalloc','transitions.rs']
print(' '.join(args).replace(str(jem.parent.resolve()),'<jemalloc>'))
subprocess.run(args,cwd=out,check=True)
exe = out/'transitions'
elf = ELFFile(io.BytesIO(exe.read_bytes()))
syms = elf.get_section_by_name('.symtab')
names = ['maybe_snapshot','is_active_validator',*(x[3] for x in plans[1][0][1][:2])]
def symbol(name):
    sym, = syms.get_symbol_by_name(name)
    return sym
for name,((raw,refs),va,n,plan) in zip(names,plans,strict=True):
    sym = symbol(name)
    start = sym['st_value']
    sec = elf.get_section(sym['st_shndx'])
    pos = start-sec['sh_addr']
    code = sec.data()[pos:pos+n]
    assert sym['st_size']==n==len(code)
    print(name,hex(start),code.hex())
    placed = bytearray(code)
    for (p,k,a,s),(*_,dest) in zip(refs,plan,strict=True):
        resolved = start+p+4+struct.unpack_from('<i',code,p)[0]
        print(p,hex(resolved),hex(dest))
        if s in names:
            assert resolved == symbol(s)['st_value']
        struct.pack_into('<i',placed,p,dest-va-p-4)
    assert placed==node.read(va,n)
print(subprocess.check_output([str(exe)],text=True).strip())

import capstone as cs

main, = [s for s in syms.iter_symbols() if 'transitions4main17' in s.name]
section = elf.get_section(main['st_shndx'])
pos = main['st_value'] - section['sh_addr']
rel = {x['r_offset']:x['r_addend'] for x in elf.get_section_by_name('.rela.dyn').iter_relocations()
       if x['r_info_type']==8}
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
entries = {symbol(name)['st_value']:name for name in names[:2]}
seen = set()
for ins in md.disasm(section.data()[pos:pos+main['st_size']],main['st_value']):
    for op in ins.operands:
        if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
            slot = ins.address + ins.size + op.mem.disp
            if rel.get(slot) in entries:
                assert ins.mnemonic == "call"
                seen.add(entries[rel[slot]])
                print(hex(ins.address),ins.bytes.hex(),ins.mnemonic,hex(slot),entries[rel[slot]])
assert seen==set(names[:2])

# Replace one crate at a time and require a runtime assertion failure.
for name,original,old,new in [
    ('reader',source,'self.active','self.next'),
    ('writer',pair['write'],'key < this.active','key <= this.active'),
    ('writer',pair['write'],'this.active = this.next','this.active = round')]:
    assert original.count(old)==1
    (out/'mut.rs').write_text(original.replace(old,new), encoding="utf-8")
    flags = [f.replace('units=16','units=4') if name=='reader' else f for f in pair['w']['FLAGS']]
    if name=='reader':
        flags.append('-Cllvm-args=--inline-threshold=75')
    subprocess.run(['rustc','+1.95.0',*flags,f'--crate-name={name}','--extern','ty=libty.rlib',
                    'mut.rs','-o','libmut.rlib'],cwd=out,check=True)
    command = [a.replace(f'{name}=lib{name}.rlib',f'{name}=libmut.rlib') for a in args]
    subprocess.run(command+['-o','mutant'],cwd=out,check=True)
    bad = subprocess.run([str(out/'mutant')],capture_output=True,text=True)
    assert bad.returncode==101 and 'assertion' in bad.stderr and 'transitions.rs:' in bad.stderr, bad.stderr
    print(old,'->',new,bad.returncode,next(line for line in bad.stderr.splitlines() if 'assertion' in line))
