"""Reuse the adjacent digest, FDE decoder and six caller checks."""
import contextlib
import io
from pathlib import Path
import runpy

with contextlib.redirect_stdout(io.StringIO()):
    trace = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                               "shallow-tree-split" / "trace_split.py"))
print("RE-009 #3923 Linux x86-64 node #115", trace["digest"])
bounds = trace["bounds"]
start, = [a for a,b in bounds.items() if a <= 0x4c5f563 < b]
end = bounds[start]
pos = start - trace["base"] + trace["offset"]
body = trace["image"][pos:pos+end-start]
print("FDE", hex(start), hex(end), trace["hashlib"].sha256(body).hexdigest())
instructions = list(trace["md"].disasm(body, start))
assert sum(i.size for i in instructions) == end - start
decoded = dict(trace["decoded"])
decoded.update((i.address,i) for i in instructions)
for site, value in [(0x4c5f563,11),(0x4c5f57c,5),(0x4c5f596,6),
                    (0x4ca4010,5),(0x4ca4170,5)]:
    i = decoded[site]
    assert i.mnemonic == "cmp" and int(i.op_str.split(", ")[1], 0) == value
for lo,hi in [(0x4c5f540,0x4c5f5cb),(0x4c5f690,0x4c5f720),
              (0x4ca3fdd,0x4ca4026),(0x4ca4112,0x4ca419a)]:
    for addr,i in decoded.items():
        if lo <= addr < hi:
            print(f"{addr:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}".rstrip())
