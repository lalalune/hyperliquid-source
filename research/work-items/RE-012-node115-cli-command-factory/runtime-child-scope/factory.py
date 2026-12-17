"""Check complete linked-factory xrefs to the two known registration slots."""
from pathlib import Path
import json
import runpy
import subprocess as sp

here = Path(__file__).resolve().parent
shared = runpy.run_path(str(here.parent / "validator-reason/check.py"))
img, bounds = shared["img"], shared["bounds"]
start = 0x564e1a0
end = bounds[start]
assert end == 0x56544a9
calls = {0x1638840: [], 0x5656bf0: []}
print("factory", hex(start), hex(end))
dump = sp.check_output(["objdump", "-d", "-Mintel", "--insn-width=16",
                        "--start-address="+hex(start), "--stop-address="+hex(end),
                        "artifacts/node/115/hl-node"], text=True)
for line in dump.splitlines():
    if "ff 15 " not in line or "call" not in line:
        continue
    pc = int(line.split(":")[0], 16)
    raw = img.read(pc, 6)
    if raw[:2] != b"\xff\x15":
        continue
    slot = pc + 6 + int.from_bytes(raw[2:], "little", signed=True)
    target = img.relative.get(slot)
    if target in calls:
        print(hex(pc), raw.hex(), hex(slot), "->", hex(target))
        calls[target].append(pc)
args = json.loads((here.parent / "records.json").read_text())["arguments"]
sites = [int(a["registration"], 16) for a in args]
assert calls[0x1638840] == sites and len(sites) == 24
assert calls[0x5656bf0] == [0x564e250, 0x564e336]
for pc in sites:
    assert calls[0x1638840] != [x for x in sites if x != pc]
print("single registration deletions detected", len(sites))
