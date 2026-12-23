"""List the .rela.dyn slot that holds 0x447ebf0 and the call [rip+x] sites that use it (static read)."""
import struct
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
secs = {s['name']: s for s in sections(image)}
rela = secs['.rela.dyn']
slots = [o for o, k, v in struct.iter_unpack('<QQq', image[rela['offset']:rela['offset'] + rela['size']]) if k == 8 and v == 0x447ebf0]
print('slots holding 0x447ebf0:', [hex(s) for s in slots])
text = secs['.text']
data = image[text['offset']:text['offset'] + text['size']]
sites = []
pos = data.find(b'\xff\x15')
while pos != -1:
    disp, = struct.unpack_from('<i', data, pos + 2)
    if text['address'] + pos + 6 + disp in slots:
        sites.append(hex(text['address'] + pos))
    pos = data.find(b'\xff\x15', pos + 1)
print('call [rip] sites:', sites)
