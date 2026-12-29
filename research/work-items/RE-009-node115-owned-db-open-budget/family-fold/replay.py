"""RE-009 #3910. Link independent family conversion against observed ELF VAs."""
import contextlib
import io
import runpy
import struct
import subprocess as sp
import tempfile
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(here.parent/'retained-options/replay.py'))
extent, sha, raw, slots, cs = (r[k] for k in ('extent','sha','raw','slots','cs'))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
targets = {'_ZN102_':0x5c40870, '10dying_next':0x5c40d00, '_ZN99_':0x5c410b0}
external = {'sdallocx':0x64df4a0, 'unwrap_failed':0x64df830,
            'panic_in_cleanup':0x64df4c0, '_Unwind_Resume':0x63f0a50}
resolved = {0x64df4a0:0x635de30,0x64df830:0x1680c10,0x64df4c0:0x1680cab}


def report():
    print('RE-009 storage node115',sha(raw),'pyelftools',elftools.__version__,'capstone',cs.__version__)
    print(r['output']('rustc','-Vv').strip())
    for slot, dest in resolved.items():
        assert slots[slot] == dest
        print('RELATIVE',hex(slot),hex(dest))


def build(tmp):
    prefix = (here.parent/'iterator-release/release.rs').read_text(encoding="utf-8").split('#[no_mangle]')[0]
    source = prefix + (here/'pairs.rs').read_text(encoding="utf-8")
    print('pairs.rs combined',sha(source.encode()))
    (tmp/'pairs.rs').write_text(source, encoding="utf-8")
    sp.run(['rustc','--edition=2021','-O','-Coverflow-checks=yes','--crate-type=rlib',
            '-Ccodegen-units=16','pairs.rs'],cwd=tmp,check=True)
    sp.run(['ar','x','libpairs.rlib'],cwd=tmp,check=True)
    for obj in sorted(tmp.glob('*.o')):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        for sec in elf.iter_sections():
            if sec.name.startswith('.text.'):
                yield elf,sec


def location(elf,sym):
    section = elf.get_section(sym['st_shndx'])
    data = section.data()
    _,n,line,col = struct.unpack('<QQII',data)
    dest = {(600,48):0x64c0ed0,(198,39):0x64c0ee8}[line,col]
    assert data == raw[dest-0x2000:dest-0x2000+24]
    rel, = elf.get_section_by_name('.rela'+section.name).iter_relocations()
    assert rel['r_offset']==rel['r_addend']==0 and rel['r_info_type']==1
    pointer = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
    path = elf.get_section(pointer['st_shndx']).data()
    assert pointer["st_value"]==0 and path[n:]==bytes(1)
    path = path[:n]
    assert slots[dest]==0x43a956 and len(path)==n and path==raw[slots[dest]:slots[dest]+n]
    assert path[:-1]+bytes([path[-1]^1]) != raw[slots[dest]:slots[dest]+n]
    assert data[:-1]+bytes([data[-1]^1]) != raw[dest-0x2000:dest-0x2000+24]
    print("rejected changed path and column",hex(dest))
    print('location',hex(dest),data.hex(),line,col,hex(slots[dest]),path.decode())
    return dest


def disasm(a):
    body = extent(a)
    print('FDE',hex(a),*map(hex,r['fde'][a]),sha(body))
    ins = {i.address:i for i in md.disasm(body,a)}
    assert sum(i.size for i in ins.values())==len(body)
    return ins


def link(elf,sec,a):
    body = sec.data()
    target = extent(a)
    print('source',sec.name,len(body),sha(body),body.hex())
    assert len(body)==len(target)
    for v,i in disasm(a).items():
        print(f"{v:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    placed = bytearray(body)
    offsets = []
    for rel in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        sym = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
        kind = {2:'PC32',4:'PLT32',9:'GOTPCREL'}[rel['r_info_type']]
        k = rel['r_offset']
        assert rel['r_addend']==-4 and placed[k:k+4]==bytes(4)
        if kind=='PC32':
            dest = location(elf,sym)
        else:
            dest, = [v for key,v in (targets|external).items() if key in sym.name]
            assert (dest in resolved)==(kind=='GOTPCREL')
        print('reloc',k,kind,sym.name,-4,hex(dest))
        offsets.append(k)
        struct.pack_into('<i',placed,k,dest-a-k-4)
    def diff(b):
        return [k for k,(x,y) in enumerate(zip(b,target)) if x!=y]
    print('raw differences',diff(body),'placed differences',diff(placed))
    assert placed==target
    for k in offsets+[0,len(body)-1]:
        bad = placed.copy()
        bad[k] ^= 1
        assert bad!=target
    print('VA',hex(a),'bytes',len(body),'raw',len(body)-len(diff(body)),
          'linked',len(placed),'rejected',len(offsets)+2)


if __name__=='__main__':
    report()
    caller = disasm(0x5c416e0)[0x5c417ad]
    assert caller.mnemonic=='call' and caller.operands[0].imm==targets['_ZN102_']
    print(hex(caller.address),caller.bytes.hex(),caller.mnemonic,caller.op_str)
    with tempfile.TemporaryDirectory(dir='work') as t:
        found = []
        for elf,sec in build(Path(t)):
            for key,a in targets.items():
                if key in sec.name:
                    link(elf,sec,a)
                    found.append(a)
        assert sorted(found)==sorted(targets.values())
