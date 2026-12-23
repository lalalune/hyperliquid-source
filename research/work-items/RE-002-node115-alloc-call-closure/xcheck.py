"""Independent cross-check of closure.py and data.py with objdump (no Capstone): counts direct call/jmp sites and
RIP-relative references inside the pinned role=alloc extents of projection.tsv. Prints the lines offline.log keeps."""
import bisect, csv, re, subprocess, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
BIN = "artifacts/node/115/hl-node"
CALLS = ["2309b80", "3d8e910", "29f5860"]
DATA = "6465188"

rows = [r for r in csv.DictReader((PACKET / "projection.tsv").open(), delimiter=chr(9)) if r["role"] == "alloc"]
ext = sorted((int(r["start"], 16), int(r["end"], 16)) for r in rows)
starts = [a for a, _ in ext]


def window(va):
    i = bisect.bisect_right(starts, va) - 1
    return ext[i] if i >= 0 and va < ext[i][1] else None


call = re.compile(r"^ *([0-9a-f]+):\s+(?:call|jmp) +(" + "|".join(CALLS) + r") ")
data = re.compile(r"^ *([0-9a-f]+):.*" + chr(35) + " " + DATA + " <")
sites = {t: [] for t in CALLS}
dsites = []
p = subprocess.Popen(["objdump", "-d", "--no-show-raw-insn", BIN], stdout=subprocess.PIPE, text=True)
for line in p.stdout:
    m = call.match(line)
    if m:
        sites[m.group(2)].append(int(m.group(1), 16))
    elif DATA in line:
        m = data.match(line)
        if m:
            dsites.append(int(m.group(1), 16))
assert p.wait() == 0
print("objdump sites, all callers:", sum(len(v) for v in sites.values()))
for t in CALLS:
    dest = int(t, 16)
    inside = [(window(s), s) for s in sites[t]]
    inside = [(w, s) for w, s in inside if w and not (w[0] <= dest < w[1])]
    print(t, "callers", len({w for w, _ in inside}), "sites", len(inside))
users = {window(s) for s in dsites} - {None}
print("objdump sites", len(dsites), "objdump alloc users", len(users))
