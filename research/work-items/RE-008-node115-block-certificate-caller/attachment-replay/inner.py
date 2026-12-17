"""Check the actual object used for differential testing."""
import subprocess as sp
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'timeout-size'))
from trace import inspect, v

base = 0x5a8e7c0
inspect(base, [])
assert v.fde(base) == (base, base+57)
target = v.read(base, 57)
obj = 'work/i3926-bytes1.o'
table = sp.check_output(['readelf', '-sWr', obj], text=True)
print('\n'.join(line.rstrip() for line in table.splitlines()))
sym, = [l.split() for l in table.splitlines() if l.endswith(' release_bytes')]
assert int(sym[1], 16) == 0 and sym[2:4] == ['57', 'FUNC']
raw = Path('work/i3926-inner.bin')
sp.run(['objcopy', '-O', 'binary', '-j', '.text.release_bytes', obj, raw], check=True)
code = bytearray(raw.read_bytes())
assert len(code) == 57 and code != target
print('raw', code.hex(), 'differences', [i for i in range(57) if code[i] != target[i]])
relas = table.split("'.rela.text.release_bytes'")[1].split('\n\n')[0].splitlines()[2:]
assert len(relas) == 2
for offset, line in zip((21, 51), relas):
    fields = line.split()
    assert int(fields[0], 16) == offset and fields[2] == 'R_X86_64_GOTPCREL'
    assert fields[4:] == ['free_storage', '-', '4']
    # The outer comparison verifies this dynamic relocation to 0x635de30.
    struct.pack_into('<i', code, offset, 0x64df4a0 - 4 - (base+offset))
assert code == target
for i in range(57):
    wrong = code.copy()
    wrong[i] ^= 1
    assert wrong != target
print('placed 57/57, 49 outside relocations, 57 corruptions rejected', code.hex())
