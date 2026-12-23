"""Control: compare the 695-byte (32-byte row) instance of BUILD with four already registered #115 windows."""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("census", HERE / "census.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
data, _, _, frames, shift = c.join.image()
bodies = [(min(n), bytes(b), c.join.fields(r)) for o in sorted(Path(sys.argv[1]).glob(c.GROUP))
          for n, b, r in c.join.helper["object_functions_xindex"](o.read_bytes()) if min(n).startswith(c.PREFIX) and len(b) == 695]
for start in (0x234B920, 0x2365DB0, 0x5B9C450, 0x5B9E930):
    target = data[start + shift:frames[start] + shift]
    for name, body, rels in bodies:
        res = c.join.compare(body, target, rels)
        print(hex(start), len(target), name[-20:], res["relocation_qualified"], res["raw_equal_bytes"])
