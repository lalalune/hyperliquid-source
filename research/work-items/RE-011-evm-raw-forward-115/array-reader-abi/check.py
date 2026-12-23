"""Compare complete Rust reader bodies, actual RELA fields and LSDA payloads."""
from pathlib import Path
from hashlib import sha256
from struct import unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import sys
import elftools
from elftools.elf.elffile import ELFFile

here = Path(__file__).parent
src = here / 'reader.rs'
node = Path('artifacts/node/115/hl-node')
b = node.read_bytes()
digest = sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-011 #3922',digest,sys.version.split()[0],elftools.__version__)
print(check_output(['rustc','-Vv'],text=True))
print('reader.rs',sha256(src.read_bytes()).hexdigest())
frames = check_output(['readelf','-wf',node],text=True)
relas = check_output(['readelf','-rW',node],text=True).splitlines()
loc, = [r for r in relas if r.startswith('00000000064c24e0 ')]
assert 'R_X86_64_RELATIVE' in loc and loc.endswith('4365e0')
assert unpack_from('<QII',b,0x64c04e8) == (60,580,59)
assert b[0x4365e0:0x4365e0+60].endswith(b'/serde_json/src/read.rs')
print(loc,b[0x64c04e0:0x64c04f8].hex(),'.../serde_json/src/read.rs:580:59')


def compare(elf, name, va, size, lsda, drop):
    section = elf.get_section_by_name('.text.'+name)
    code = section.data()
    raw = b[va-4096:va-4096+size]
    assert f'pc={va:016x}..{va+size:016x}' in frames
    assert len(code) == size
    print(name,hex(va),size,'target',raw.hex(),'rust',code.hex())
    want = [(4,'position',0x5c56920),(9,'syntax',0x64e0b08)]
    if name == 'peek':
        want += [(2,'.data.rel.ro.',0x64c24e0),(9,'panic_const_add_overflow',0x64df520)]
    want += [(4,'drop_in_place',drop),(4,'_Unwind_Resume',0x63f0a50),(9,'panic_in_cleanup',0x64df4c0)]
    fields = elf.get_section_by_name('.rela.text.'+name)
    syms = elf.get_section(fields['sh_link'])
    mask = set()
    for rel,(kind,role,dest) in zip(fields.iter_relocations(),want,strict=True):
        sym = syms.get_symbol(rel['r_info_sym'])
        label = sym.name or elf.get_section(sym['st_shndx']).name
        off = rel['r_offset']
        actual = va+off+4+unpack_from('<i',raw,off)[0]
        print(off,kind,label,rel['r_addend'],hex(actual))
        assert role in label and rel['r_info_type'] == kind and rel['r_addend'] == -4
        assert actual == dest and code[off:off+4] == bytes(4)
        mask.update(range(off,off+4))
    def matches(candidate):
        return all(a == c or i in mask for i,(a,c) in enumerate(zip(raw,candidate,strict=True)))
    assert matches(code) and not matches(bytes([code[0]^1])+code[1:])
    table = elf.get_section_by_name('.gcc_except_table.'+name).data()
    target = b[lsda:lsda+len(table)]
    print('LSDA',hex(lsda),target.hex(),table.hex())
    assert len(table) == (32 if name == 'peek' else 28) and table == target
    assert table != target[:7]+bytes([target[7]^1])+target[8:]
    # Compare the actual CFA program, excluding the header and LSDA pointer.
    eh = elf.get_section_by_name('.eh_frame').data()
    fixups = elf.get_section_by_name('.rela.eh_frame')
    labels = elf.get_section(fixups['sh_link'])
    offsets = {}
    for entry in fixups.iter_relocations():
        sym = labels.get_symbol(entry['r_info_sym'])
        if isinstance(sym['st_shndx'],int):
            key = elf.get_section(sym['st_shndx']).name
            if key in ('.text.'+name,'.gcc_except_table.'+name):
                assert entry['r_info_type'] == 2 and entry['r_addend'] == 0
                offsets[key] = entry['r_offset']
    source = offsets['.text.'+name]-8
    assert offsets['.gcc_except_table.'+name] == source+17
    fde = 0xca6ed8 + {0x16ffc80:0x3d0b00,0x17009c0:0x3d0b30,
                      0x5c50df0:0x723be8,0x5c52670:0x723c18}[va]
    assert fde+8+unpack_from('<i',b,fde+8)[0] == va
    assert fde+17+unpack_from('<i',b,fde+17)[0] == lsda
    for data,index in [(b,fde),(eh,source)]:
        assert unpack_from('<I',data,index)[0] == 44
        assert unpack_from('<IB',data,index+12) == (size,4)
    print('FDE',hex(fde),b[fde:fde+48].hex(),eh[source:source+48].hex())
    assert b[fde+21:fde+48] == eh[source+21:source+48]
    equal = sum(a==c for a,c in zip(code,raw))
    print('equal',equal,'unmasked',size-len(mask),'rejected opcode and LSDA mutation')
    return equal,size-len(mask),len(table)


with TemporaryDirectory(dir='work') as tmp:
    flags = ['rustc','--edition=2021','-O','-Coverflow-checks=yes',src]
    objects = []
    for i in range(2):
        obj = Path(tmp)/f'{i}.o'
        check_output(flags+['--crate-type=lib','--emit=obj','-o',obj])
        objects.append(obj.read_bytes())
    assert objects[0] == objects[1]
    print('two objects',sha256(objects[0]).hexdigest())
    with obj.open('rb') as stream:
        elf = ELFFile(stream)
        results = [compare(elf,*row) for row in [
            ('peek',0x16ffc80,102,0x196e88,0x1704680),
            ('peek',0x5c50df0,102,0x3fde70,0x5c537a0),
            ('current',0x17009c0,71,0x196ea8,0x1704680),
            ('current',0x5c52670,71,0x3fde90,0x5c537a0)]]
        print('raw equal, unmasked equal, LSDA',*map(sum,zip(*results)))
    probe = Path(tmp)/'test'
    check_output(flags+['--test','-o',probe])
    log = check_output([probe],text=True)
    assert '1 passed' in log
    print(log.split('finished in')[0].strip())
