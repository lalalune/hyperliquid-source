"""Read the 9-entry length jump table each Trigger visitor copy loads and print its targets as offsets in the function."""
import json, struct, importlib.util
from pathlib import Path
PACKET = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('base', PACKET.parent / 'RE-001-node115-base-l1map-from-iter/verify.py')
base = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(base)
image = base.Image()
for r in json.loads((PACKET / 'records.json').read_text())['records']:
    for x in r['relocations']:
        t = int(x['destination'], 16)
        rows = struct.unpack('<9i', image.read(t, 36))
        print(hex(r['start']), hex(t), [hex(t + v - r['start']) for v in rows])
