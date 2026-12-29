"""RE-009 #3910. Split the family conversion library from the allocator."""
import io
import runpy
import subprocess as sp
import tempfile
from pathlib import Path

assert __debug__
here = Path(__file__).resolve().parent
f = runpy.run_path(str(here.parent/'pair-reserve/replay.py'))['f']
f.external.pop('malloc')
f.external.update({'aligned_resize':0x64df580,'plain_resize':0x64df588,
                   'mallocx':0x64df590})
f.resolved.update({0x64df580:0x635a790,0x64df588:0x635a7a0,0x64df590:0x63577f0})


def build(tmp):
    prefix = (here.parent/'iterator-release/release.rs').read_text(encoding="utf-8").split('#[no_mangle]')[0]
    source = prefix.split('\n',1)[1] + (here.parent/'family-fold/pairs.rs').read_text(encoding="utf-8")
    marker = 'unsafe fn dealloc'
    assert source.count(marker) == 1
    source = source.replace(marker,(here/'resize.rs').read_text(encoding="utf-8")+marker)
    source = source.replace('malloc(', 'plain_allocate(')
    f.external['plain_allocate'] = 0x64df480
    allocator,rest = source.split('#[cfg(not(probe))]\nextern')
    (tmp/'pairs.rs').write_text('extern crate alloc; use alloc::string::String;\nextern'+rest, encoding="utf-8")
    (tmp/'app.rs').write_text('extern crate pairs;\n'+allocator.replace('use alloc::string::String;', ''), encoding="utf-8")
    sp.run(['rustc','--edition=2021','-O','-Coverflow-checks=yes','--crate-type=rlib',
            '-Ccodegen-units=64','-Cembed-bitcode=yes','pairs.rs'],cwd=tmp,check=True)
    cmd = ['rustc','--edition=2021','-O','-Coverflow-checks=yes','--crate-type=staticlib',
           '-Ccodegen-units=64','-Clto=thin','--extern','pairs=libpairs.rlib','app.rs']
    for file in ("pairs.rs","app.rs"):
        print(file,f.sha((tmp/file).read_bytes()))
    print(*cmd)
    sp.run(cmd,cwd=tmp,check=True)
    sp.run(['ar','x','libapp.a'],cwd=tmp,check=True)
    for obj in sorted(tmp.glob('*pairs*.o')):
        elf = f.ELFFile(io.BytesIO(obj.read_bytes()))
        for sec in elf.iter_sections():
            if sec.name.startswith('.text.'):
                yield elf,sec


def child(elf, sec, key, sections):
    refs = [elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym']).name
            for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations()]
    name, = {n for n in refs if key in n}
    item, = [(e,s) for e,s in sections if s.name.endswith('.'+name)]
    print('reference',name)
    return item


def insertion(elf,sec):
    import struct
    a = 0x5c3fc00
    target = f.extent(a)
    body = sec.data()
    assert len(body)==len(target)==300
    print('source',sec.name,f.sha(body),body.hex())
    for v,i in f.disasm(a).items():
        print(f"{v:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    slot = 0x64dfb50
    line, = [line for line in f.r['output']('readelf','-Wr',f.r['node']).splitlines()
             if line.startswith(f'{slot:016x} ')]
    assert 'R_X86_64_GLOB_DAT' in line and 'memcmp@GLIBC_2.2.5 + 0' in line
    print(line)
    placed = bytearray(body)
    fields = []
    for rel in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        name = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym']).name
        k = rel['r_offset']
        assert name=='memcmp' and rel['r_info_type']==9 and rel['r_addend']==-4
        assert placed[k:k+4]==bytes(4)
        print('GOTPCREL',k,name,-4,hex(slot))
        struct.pack_into('<i',placed,k,slot-a-k-4)
        fields.append(k)
    assert fields==[165,269] and placed==target
    print('raw differences',[i for i,(x,y) in enumerate(zip(body,target)) if x!=y])
    for k in fields+[0,299]:
        bad = placed.copy()
        bad[k] ^= 1
        assert bad!=target
    print('VA',hex(a),'bytes',300,'raw',sum(x==y for x,y in zip(body,target)),
          'linked',300,'rejected',4)


if __name__ == '__main__':
    f.external.update({'_ZN98_':0x5c416e0,'append178':0x5c3f1b0,
                       'insertion_sort_shift':0x5c3fc00,'handle_alloc_error':0x64df490,
                       'driftsort_main':0x64ec448,'ptr89drop_in_place':0x5c40b70})
    f.resolved.update({0x64df490:0x141e251,0x64ec448:0x5c41320})
    f.report()
    call = f.disasm(0x3d5ed10)[0x3d5faad]
    assert call.mnemonic=='call' and call.operands[0].imm==0x5c409d0
    print(hex(call.address),call.bytes.hex(),call.mnemonic,call.op_str)
    with tempfile.TemporaryDirectory(dir='work') as t:
        sections = list(build(Path(t)))
        outer, = [(e,s) for e,s in sections if '_ZN136_' in s.name]
        f.link(*outer,0x5c409d0)
        table = runpy.run_path(str(here.parent/'pair-reserve/replay.py'))['table']
        table(*outer,0x5c409d0,28)
        f.link(*child(*outer,'ptr89drop',sections),0x5c40b70)
        insertion(*child(*outer,'insertion_sort_shift',sections))
        vec = child(*outer,'_ZN98_',sections)
        f.external['ptr89drop_in_place'] = 0x5c41650
        f.link(*vec,0x5c416e0)
        table(*vec,0x5c416e0,52)
        f.link(*child(*vec,'ptr89drop',sections),0x5c41650)
        grow, = [s for e,s in sections if '11finish_grow' in s.name]
        print('unmatched finish_grow',len(grow.data()),f.sha(grow.data()),
              len(f.extent(0x5c414d0)),f.sha(f.extent(0x5c414d0)))
