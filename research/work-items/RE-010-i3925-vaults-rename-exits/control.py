"""Compare the alternative borrows and CGU counts to the authenticated 640-byte rename."""
import io
from pathlib import Path
import runpy
import sys

from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here/'check.py'))['base']
root = Path(sys.argv[1])
_, _, target = base['target_facts']()
for tag in ('reference256','deref256','deref3','reference3'):
    path = (root/(tag+'.elf') if tag!='reference3' else
            root/'b1/x86_64-unknown-linux-gnu/release/hl_i3925_b1_bin')
    data = path.read_bytes()
    elf = ELFFile(io.BytesIO(data))
    s, = [s for s in elf.get_section_by_name('.symtab').iter_symbols() if 'modify_sub_account' in s.name]
    a,n = s['st_value'],s['st_size']
    offset, = elf.address_offsets(a,n)
    fde,calls,pads = base['decode_fde'](data,a)
    assert fde['range']==n
    lines = base['objdump']([f'--start-address={a}',f'--stop-address={a+n}',str(path)])
    ins = base['instruction_lines'](lines)
    scores = base['metrics']({'insns':ins},target)
    residual = base['err_sites'](list(enumerate(ins)))
    print(tag,n,base['digest'](data[offset:offset+n]),len(ins),scores['normalized_equal_instructions'],
          [p-a for p in pads],residual)
    assert (n,len(ins),scores['normalized_equal_instructions'],[p-a for p in pads]) == {
        'reference256':(607,152,110,[576]),
        'deref256':(644,158,155,[600,605]),
        'deref3':(644,158,155,[600,605]),
        'reference3':(640,157,157,[596,601])}[tag]
    assert residual == [['0x18','0x8'], ['0x10','0x8'] if tag.startswith('deref') else ['0x8']]
