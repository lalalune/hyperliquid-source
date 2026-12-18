"""Independently check registered switch bases and signed cells using GNU objdump."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess

HERE = Path(__file__).resolve().parent
NODE = HERE.parents[2] / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check(ok):
    if not ok:
        raise ValueError("invalid switch evidence")


def main():
    raw = NODE.read_bytes()
    data = (HERE / "linked.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_bytes())
    check(doc["target_sha256"] == sha256(raw).hexdigest() == SHA)
    todo = []
    end = off = 0
    for r in doc["sections"]:
        a, f = int(r["va"], 16), int(r["consumer"], 16)
        check(end <= a)
        end = a + r["size"]
        check(raw[a:end] == data[off:off+r["size"]])
        off += r["size"]
        todo.append((f, f+r["length"], a, r))
    check(off == len(data))
    groups = []
    for row in sorted(todo):
        if not groups or row[0] - groups[-1][-1][1] > 16384:
            groups.append([])
        groups[-1].append(row)
    cells = refs = wrong = 0
    for rows in groups:
        lines = subprocess.check_output(["objdump", "-dw", "--start-address="+hex(rows[0][0]),
                                         "--stop-address="+hex(rows[-1][1]), NODE], text=True)
        instructions = {int(k, 16): v for k, v in
                        re.findall(r"^\s*([0-9a-f]+):\s+(.+)$", lines, re.M)}
        for f, stop, a, r in rows:
            bases = set()
            for offset, b, code in r["refs"]:
                line = instructions[f+offset]
                check(line.replace(" ", "").startswith(code) and "lea" in line)
                check(int(line.split("#")[1].split()[0], 16) == a+b)
                refs += 1
                bases.add(b)
            check(0 in bases)
            for i in range(a, a+r["size"], 4):
                if i-a in bases:
                    base = i
                delta = struct.unpack_from("<i", raw, i)[0]
                dest = base+delta
                check(f <= dest < stop and dest in instructions and "(bad)" not in instructions[dest])
                cells += 1
                wrong += not (f <= a+delta < stop and a+delta in instructions)
    print(SHA, len(groups), "objdump ranges", len(todo), "tables", refs, "refs", cells,
          "cells", wrong, "invalid targets with section base")


if __name__ == "__main__":
    main()
