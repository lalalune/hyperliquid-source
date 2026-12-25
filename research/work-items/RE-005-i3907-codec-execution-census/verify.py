#!/usr/bin/env python3
"""RE-005 #3907: which of the 337 functions of the closed serialization inventory ever run in an emulation packet.

"Covered" here means that a verifier under research/work-items/ interpreted instructions of the function from the
unmodified bytes of #115 and that this verifier exited 0. Naming an address in a packet does not count, and neither
do runs on patched bytes.

executed.tsv    verifier script, function, executed instruction runs as offsets from the function's start
functions.tsv   one row per inventory function: instructions, executed instructions, number of verifiers
not_counted.tsv verifiers that name an inventory function and use an interpreter but did not exit 0 here

    python3 research/work-items/RE-005-i3907-codec-execution-census/verify.py                  # check the tables
    python3 research/work-items/RE-005-i3907-codec-execution-census/verify.py --trace SCRIPT   # rerun one verifier
    python3 research/work-items/RE-005-i3907-codec-execution-census/verify.py --collect DIR    # rebuild from traces

--trace runs SCRIPT (a path from executed.tsv) with a hook on its interpreter class and compares what it executed with
the recorded rows. The ELF is read as data after its SHA-256 check (tools/x86_115.py) and never executed.
"""
from __future__ import annotations

import bisect
import csv
import glob
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

INVENTORY = ROOT / "research/work-items/RE-005-node115-serialization-codec-closure/inventory.tsv"
FUNCTIONS_HEADER = "start\tend\tbytes\trole\towner\tinstructions\texecuted\tverifiers"


def inventory():
    with INVENTORY.open() as f:
        return [(int(r["start"], 16), int(r["end"], 16), r["role"], r["owner"]) for r in csv.DictReader(f, delimiter="\t")]


def layout(img, functions):
    """Instruction boundaries. capstone, because x86_115 does not decode every opcode of the inventory."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for start, end, *_ in functions:
        body = bytes(img.blob[img.offset(start):img.offset(start) + end - start])
        out[start] = [(at, at + size) for at, size, _, _ in md.disasm_lite(body, start)]
        if not out[start] or out[start][-1][1] != end:
            raise X.EvidenceError("%#x does not decode to its end" % start)
    return out


def runs(rows, executed):
    """Maximal runs of executed instructions, as start-end offsets."""
    out = []
    for at, end in rows:
        if at in executed:
            if out and out[-1][1] == at:
                out[-1][1] = end
            else:
                out.append([at, end])
    return out


def recorded(script, pcs, functions, code):
    starts = [f[0] for f in functions]
    by = defaultdict(set)
    for pc in pcs:
        i = bisect.bisect_right(starts, pc) - 1
        if i >= 0 and pc < functions[i][1]:
            by[starts[i]].add(pc)
    lines = []
    for start, hits in sorted(by.items()):
        if stray := hits - {at for at, _ in code[start]}:
            raise X.EvidenceError("%s: %#x is not an instruction of %#x" % (script, min(stray), start))
        text = ",".join("%x-%x" % (a - start, b - start) for a, b in runs(code[start], hits))
        lines.append("%s\t%#x\t%s" % (script, start, text))
    return lines


def table(lines, functions, code):
    hit, users = defaultdict(set), defaultdict(set)
    for line in lines:
        script, start, text = line.split("\t")
        start = int(start, 16)
        known = {at: end for at, end in code[start]}
        for part in text.split(","):
            a, b = (start + int(n, 16) for n in part.split("-"))
            while a < b:
                hit[start].add(a)
                a = known[a]  # KeyError: not an instruction boundary
            if a != b:
                raise X.EvidenceError("run end %#x" % b)
        if not (ROOT / script).is_file():
            raise X.EvidenceError("missing verifier %s" % script)
        users[start].add(script)
    return ["%#x\t%#x\t%d\t%s\t%s\t%d\t%d\t%d" % (s, e, e - s, role, owner, len(code[s]), len(hit[s]), len(users[s]))
            for s, e, role, owner in functions]


def script_of(name):
    packet, *rest = name.split("@")
    return "research/work-items/%s/%s.py" % (packet, "/".join(rest) or "verify")


def summary(rows):
    out = defaultdict(lambda: [0, 0, 0, 0])
    for row in rows:
        f = row.split("\t")
        c = out[f[3]]
        c[0] += 1
        c[1] += int(f[2])
        if f[6] == "0":
            c[2] += 1
            c[3] += int(f[2])
    return {role: tuple(c) for role, c in sorted(out.items())}


def trace(script, out, *args):
    return subprocess.run([sys.executable, "-B", str(HERE / "trace_run.py"), script, out, *args], cwd=ROOT)


def pcs_of(prefix):
    return {int(line, 16) for f in glob.glob(glob.escape(prefix) + ".*[0-9]") for line in open(f)}


def main():
    img = X.load_image()
    functions = inventory()
    code = layout(img, functions)
    if "--collect" in sys.argv:
        where = Path(sys.argv[sys.argv.index("--collect") + 1])
        lines, failed = [], []
        status = {row.split("\t")[0]: row.split("\t", 3) for row in (where / "status.tsv").read_text().splitlines()}
        for name, code_, _, tail in (status[n] for n in sorted(status)):
            script = script_of(name)
            if code_ != "0":
                last = [t for t in tail.split(" | ") if t.strip()]
                failed.append("%s\t%s\t%s" % (script, code_, re.sub(r"\s+", " ", last[-1] if last else "")[:160]))
                continue
            lines += recorded(script, pcs_of(str(where / name)), functions, code)
        (HERE / "executed.tsv").write_text("\n".join(["verifier\tfunction\texecuted", *lines]) + "\n")
        (HERE / "not_counted.tsv").write_text("\n".join(["verifier\texit\tlast line", *failed]) + "\n")
        (HERE / "functions.tsv").write_text("\n".join([FUNCTIONS_HEADER, *table(lines, functions, code)]) + "\n")
    lines = (HERE / "executed.tsv").read_text().splitlines()[1:]
    if "--trace" in sys.argv:
        script = sys.argv[sys.argv.index("--trace") + 1]
        want = [line for line in lines if line.split("\t")[0] == script]
        with tempfile.TemporaryDirectory() as tmp:
            if trace(script, tmp + "/pcs").returncode:
                raise SystemExit("%s failed" % script)
            got = recorded(script, pcs_of(tmp + "/pcs"), functions, code)
        if got != want:
            print("MISMATCH: %s executes something else now" % script, file=sys.stderr)
            return 1
        print("OK: %s executes the %d recorded functions as recorded" % (script, len(got)))
        return 0
    rows = table(lines, functions, code)
    if (HERE / "functions.tsv").read_text().splitlines() != [FUNCTIONS_HEADER, *rows]:
        print("MISMATCH: functions.tsv", file=sys.stderr)
        return 1
    # A changed run must be noticed.
    first = lines[0].rsplit("-", 1)
    try:
        table([first[0] + "-%x" % (int(first[1], 16) + 1), *lines[1:]], functions, code)
        raise SystemExit("control: a run that ends inside an instruction was accepted")
    except (X.EvidenceError, KeyError):
        pass
    if table(lines[1:], functions, code) == rows:
        raise SystemExit("control: a dropped row was not noticed")
    for role, (n, size, open_n, open_size) in summary(rows).items():
        print("%-26s %3d functions %6d B; never executed: %3d, %5d B" % (role, n, size, open_n, open_size))
    done = sum(int(r.split("\t")[6]) for r in rows), sum(int(r.split("\t")[5]) for r in rows)
    print("OK: %d functions, %d of %d instructions executed by %d verifiers; %d verifiers not counted"
          % (len(rows), *done, len({line.split("\t")[0] for line in lines}),
             len((HERE / "not_counted.tsv").read_text().splitlines()) - 1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
