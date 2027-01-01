"""Offline Rust build; no comparison or captured executable is executed."""
from pathlib import Path
import subprocess
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent

def build():
    d = P / '.build'
    d.mkdir(exist_ok=True)
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--lib', '--offline', '--locked', '--manifest-path', str(P/'Cargo.toml'), '--target-dir', str(d/'deps'), '-j4'], check=True)
    deps=d/'deps/release/deps'
    allocator,=deps.glob('libtikv_jemallocator-*.rlib')
    flags=['rustc','+1.95.0','--edition=2021','-O','-C','overflow-checks=yes','-C','codegen-units=16','-L',f'dependency={deps}','--extern',f'support={d}/deps/release/libsupport.rlib']
    subprocess.run([*flags,'--crate-type=rlib','--crate-name=model',str(P/'harness.rs'),'-o',str(d/'libmodel.rlib')],check=True)
    subprocess.run([*flags,'--extern',f'tikv_jemallocator={allocator}','--extern',f'model={d}/libmodel.rlib','--crate-name=app','-C','lto=thin','-C','save-temps',str(P/'main.rs'),'-o','app'],cwd=d,check=True)
    out={}
    for path in sorted(d.glob('app.libmodel*.rcgu.o')):
        with path.open('rb') as f:
            elf=ELFFile(f); syms=elf.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                if sym['st_info']['type']!='STT_FUNC' or not sym['st_size']:continue
                sec=elf.get_section(sym['st_shndx']);start=sym['st_value'];size=sym['st_size']
                table=elf.get_section_by_name('.rela'+sec.name);refs=[]
                for r in table.iter_relocations() if table else []:
                    if start<=r['r_offset']<start+size:
                        dst=syms.get_symbol(r['r_info_sym']);name=dst.name or elf.get_section(dst['st_shndx']).name.removeprefix('.text.')
                        refs.append(dict(offset=r['r_offset']-start,type=r['r_info_type'],addend=r['r_addend'],symbol=name))
                out[sym.name]=(sec.data()[start:start+size],refs)
    return out
if __name__=='__main__':
    import json
    for name,(code,refs) in build().items():
        if 'drop_in_place' in name:print(name,len(code),json.dumps(refs, sort_keys=True))
