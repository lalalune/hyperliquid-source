set -eu
src=src/node115-stake-count-gate/member_map.rs
mkdir -p work/member_before
git show 9eb994f721088a61c26570109c3c3669659c1c04:"$src" >work/member_before/member_map.rs
rustc --crate-name probe -Cllvm-args=-rotation-max-header-size=3 \
    -Cllvm-args=-inline-threshold=30 -O -Clto=thin -Ccodegen-units=1 \
    -Coverflow-checks=yes work/member_before/member_map.rs -o work/member_before/probe
python3 - <<'PY'
from elftools.elf.elffile import ELFFile
import struct
e = ELFFile(open('work/member_before/probe','rb'))
sym, = e.get_section_by_name('.symtab').get_symbol_by_name('member_count')
def read(va, size):
    e.stream.seek(next(e.address_offsets(va,size)))
    return e.stream.read(size)
ip = sym['st_value'] + 501
loc = ip + 4 + int.from_bytes(read(ip,4),'little',signed=True)
ptr, = [r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations()
        if r['r_offset']==loc and r['r_info_type']==8]
_, size, line, col = struct.unpack('<QQII',read(loc,24))
path = read(ptr,size)
print(hex(loc),path,line,col)
if not path.endswith(b'member_map.rs'):
    raise ValueError('missing old location')
PY
