"""Corrupt copies of the three consumer objects and check rejection reasons."""
import contextlib
import importlib.util
import io
from pathlib import Path
import shutil
import sys
import tempfile

from elftools.elf.elffile import ELFFile

spec = importlib.util.spec_from_file_location('consumers', Path(__file__).with_name('census.py'))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


def mutate(folder, symbol, prefix, offset):
    for obj in sorted(folder.glob('*.rcgu.o')):
        with obj.open('rb') as stream:
            section = ELFFile(stream).get_section_by_name(prefix+symbol)
            if section is None:
                continue
            c.require(offset < section.data_size, 'mutation outside section')
            pos = section['sh_offset']+offset
        data = bytearray(obj.read_bytes())
        data[pos] ^= 1
        obj.write_bytes(data)
        return
    raise ValueError('missing section')


print('RE-009 #3910 Linux x86-64 node #115', c.SHA)
for lane, group in c.LANES.items():
    folder = Path(sys.argv[1])/lane
    name, _ = c.lookup(folder, '12consume_iter17h', True)
    for section, k, expected in [('.text.', 121, 'RELA operand'), ('.text.', 3, 'placement'),
                                 ('.rela.text.', 16, 'RELA operand'), ('.gcc_except_table.', 5, 'LSDA')]:
        with tempfile.TemporaryDirectory(dir='work') as scratch:
            out = Path(scratch)
            for obj in sorted(folder.glob('*.rcgu.o')):
                shutil.copyfile(obj, out/obj.name)
            mutate(out, name, section, k)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    c.check(out, '12consume_iter', group[4], group[6])
            except ValueError as e:
                c.require(str(e) == expected, 'unexpected rejection '+str(e))
                print(lane, hex(group[4]), section, k, 'rejected', e)
            else:
                raise ValueError('mutation accepted')
