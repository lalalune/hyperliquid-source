"""RE-009 #3910: trace the family collector through scratch allocation and drift."""
import runpy
import struct
import tempfile
from pathlib import Path

assert __debug__
base = Path(__file__).resolve().parent.parent
p = runpy.run_path(str(base/'pair-collector/replay.py'))
f = p['f']
table = runpy.run_path(str(base/'pair-reserve/replay.py'))['table']
f.resolved.update({0x64ec448:0x5c41320, 0x64ec440:0x5c3fd30})
f.report()
imports = {'memcmp':0x64dfb50, 'memcpy':0x64df508}
rows = f.r['output']('readelf','-Wr',f.r['node']).splitlines()
for name, slot in imports.items():
    line, = [x for x in rows if x.startswith(f'{slot:016x} ')]
    assert 'R_X86_64_GLOB_DAT' in line and ' '+name+'@GLIBC_' in line
    print(line)
del rows


def compare(item, va, bindings, local=None):
    elf, sec = item
    body = sec.data()
    target = f.extent(va)
    print('source',sec.name,len(body),f.sha(body),body.hex())
    assert len(body)==len(target)
    for v,i in f.disasm(va).items():
        print(f"{v:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    placed = bytearray(body)
    offsets = []
    for rel in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        sym = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
        k = rel['r_offset']
        name = sym.name
        if not name:
            assert k==280 and sym['st_info']['type']=='STT_SECTION' and sym['st_value']==0
            child = elf.get_section(sym['st_shndx'])
            assert local is not None and child.name==local.name and 'ptr89drop_in_place' in child.name
            name = child.name
        key, = [s for s in bindings if s in name]
        dest = bindings[key]
        kind = 9 if dest in f.resolved or dest in imports.values() else 4
        assert rel['r_info_type']==kind and rel['r_addend']==-4 and placed[k:k+4]==bytes(4)
        print('reloc',k,kind,name,-4,hex(dest))
        struct.pack_into('<i',placed,k,dest-va-k-4)
        offsets.append(k)
    print('raw differences',[i for i,(a,b) in enumerate(zip(body,target)) if a!=b])
    assert placed==target
    for k in range(len(body)):
        bad = placed.copy()
        bad[k] ^= 1
        assert bad!=target
    print('VA',hex(va),'bytes',len(body),'raw',sum(a==b for a,b in zip(body,target)),
          'linked',len(placed),'relocations',len(offsets),'rejected',len(body))
    return placed


with tempfile.TemporaryDirectory(dir='work') as t:
    sections = list(p['build'](Path(t)))
    outer, = [(e,s) for e,s in sections if '_ZN136_' in s.name]
    main = p['child'](*outer,'driftsort_main',sections)
    call = f.disasm(0x5c409d0)[0x5c40b4e]
    assert call.mnemonic=='call' and call.address+call.size+call.disp==0x64ec448
    print(hex(call.address),call.bytes.hex(),call.op_str)
    e,s = main
    rel, = [r for r in e.get_section_by_name('.rela'+s.name).iter_relocations() if r['r_offset']==280]
    cleanup = e.get_section(e.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])['st_shndx'])
    buf = compare(main,0x5c41320,{'12handle_error':0x64df498,'plain_allocate':0x64df480,
                  '5drift4sort':0x5c41840,'sdallocx':0x64df4a0,'ptr89drop':0x5c41140,
                  '_Unwind_Resume':0x63f0a50},cleanup)
    table(e,s,0x5c41320,20)
    for wrong in (0x5c40b70,0x5c41650):
        bad = buf.copy()
        struct.pack_into('<i',bad,280,wrong-0x5c41320-284)
        assert bad!=f.extent(0x5c41320)
        print('rejected alternate drop',hex(wrong))
    compare((e,cleanup),0x5c41140,{'sdallocx':0x64df4a0,'destroy':0x64e20a0})
    drift = p['child'](*main,'5drift4sort',sections)
    compare(drift,0x5c41840,imports|{'9quicksort':0x64ec440})
    _,quick = p['child'](*drift,'9quicksort',sections)
    target = f.extent(0x5c3fd30)
    print('unmatched quicksort',len(quick.data()),f.sha(quick.data()),len(target),f.sha(target))
