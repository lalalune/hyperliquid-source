"""Check both symbol-relative call relocations and raw encodings."""
from pathlib import Path
import re
import subprocess
import sys

obj = sys.argv[1]
node = Path('artifacts/node/115/hl-node').read_bytes()
rel = subprocess.check_output(['readelf', '-Wr', obj], text=True)
for name, va, off in [('single', 0x537913f, 0x35), ('tag84', 0x5379a85, 0x45)]:
    section = rel.split("'.rela.text." + name + "'")[1].split('\n\n')[0]
    if not re.search(rf'^0*{off+2:x}\s+\w+\s+R_X86_64_GOTPCREL\s+0+ bcmp - 4$', section, re.M):
        raise ValueError(section)
    path = Path(obj).with_suffix('.raw')
    subprocess.run(['objcopy', '--dump-section', f'.text.{name}={path}', obj], check=True)
    source = path.read_bytes()[off:off+6]
    path.unlink()
    target = node[va-4096:va-4096+6]
    if source != bytes.fromhex('ff1500000000') or source[:2] != target[:2]:
        raise ValueError(name)
    if va+6+int.from_bytes(target[2:], 'little', signed=True) != 0x64df9f8:
        raise ValueError(va)
    print(name, hex(off), source.hex(), hex(va), target.hex(), 'bcmp', source == target)
