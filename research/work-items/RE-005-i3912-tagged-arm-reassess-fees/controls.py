"""Compare every ReassessFeesAction serializer body in a build directory with node #115 0x46d72c0."""
import glob
import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
spec = importlib.util.spec_from_file_location('v', Path(__file__).resolve().parent / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
t = [s for s in sections(node) if s['name'] == '.text'][0]
sh = t['offset'] - t['address']
tb = node[0x46D72C0 + sh:0x46D7389 + sh]
for p in sorted(glob.glob(sys.argv[1] + '/*.o')):
    for f in v.parse_obj_funcs(Path(p)):
        if 'ReassessFeesAction' in f['symbol'] and '9serialize' in f['symbol']:
            q = len(f['body']) == len(tb) and byte_progress.compare(f['body'], tb, f['relocations'])['relocation_qualified']
            print(len(f['body']), 'B vs 201 B:', 'relocation-qualified' if q else 'differs')
