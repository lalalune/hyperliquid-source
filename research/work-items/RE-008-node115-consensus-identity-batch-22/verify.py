"""RE-008 #3926. Rebuild message signing, vote admission and two certificate steps, and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "queries", HERE.parent / "RE-008-node115-consensus-identity-batch-21/verify.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
from verify import Target, SHA, ROOT, check, sha

base = prior.base
PLT32, GOTPCREL = prior.PLT32, prior.GOTPCREL
SIGN, VERIFY = 0x64e1390, 0x64e64b8
prior.HERE = HERE
prior.SLOTS = {slot: prior.SLOTS[slot] for slot in (
    prior.MALLOC, prior.SDALLOCX, prior.ALLOC_ERROR, prior.ABORT, prior.UNWRAP, prior.STAKES, prior.GROW)}
prior.SLOTS |= {SIGN: 0x1588750, VERIFY: 0x57e8bd0}
prior.IMPORTS = {prior.MEMCPY: b"memcpy"}

FREE, COPY, RESUME, CLEANUP = prior.FREE, prior.COPY, prior.RESUME, prior.CLEANUP
ALLOC = ("_rjem_malloc", GOTPCREL, prior.MALLOC)
GROW = ("RawVec$LT$T$C$A$GT$8grow_one", GOTPCREL, prior.GROW)
STEP = ("IntoIter$LT$K$C$V$C$A$GT$10dying_next", PLT32, 0x2448aa0)
ADVANCE = ("4node5State7advance", PLT32, 0x2e19920)
KEY = ("5rules3Key4sign", GOTPCREL, SIGN)
DIGEST = ("4node6digest6digest", PLT32, 0x57e8d40)


def drop(name, dest):
    return f"drop_in_place$LT$rules..{name}$GT$", PLT32, dest


def unwinds(name, dest):
    return [DIGEST, KEY, COPY, drop(name, dest), RESUME, CLEANUP]


MESSAGE = drop("Message", 0x2df9a70)
ONE = r"4node6signed4sign17h"
FUNCTIONS = [
    ("take a quorum certificate", r"4node5State10process_qc17h", 0x2e08750, 676, [
        ("4node6record", PLT32, 0x2e1fe30), ADVANCE, FREE, FREE, STEP, ADVANCE, STEP, drop("Qc", 0x2df8ec0),
        CLEANUP, RESUME]),
    ("sign and queue a timeout", r"4node5State12send_timeout17h", 0x2e154e0, 722, [
        prior.tree(0x2467470), prior.ring(0x24ed2b0), ("4node6signed4sign", PLT32, 0x2786260), GROW, COPY,
        ("rules..Tc$u20$as$u20$core..clone..Clone$GT$5clone", PLT32, 0x2e30150), GROW, COPY, *prior.NO_ROOT,
        MESSAGE, CLEANUP, MESSAGE, RESUME, CLEANUP]),
    ("admit a signed vote", r"4node6signed10admit_vote17h", 0x27865d0, 325, [
        ("5rules10Validators6stakes", GOTPCREL, prior.STAKES), ("5rules6verify", GOTPCREL, VERIFY), COPY]),
    ("sign a peer message", ONE, 0x27861e0, 119, [DIGEST, KEY]),
    ("sign a timeout", ONE, 0x2786260, 330, [
        ALLOC, DIGEST, KEY, COPY, FREE, ("18handle_alloc_error", GOTPCREL, prior.ALLOC_ERROR), FREE,
        drop("TimeoutBody", 0x2780060), RESUME, CLEANUP]),
    ("sign a block", ONE, 0x27863b0, 187, unwinds("Block", 0x277ff00)),
    ("sign a status", ONE, 0x2786470, 187, unwinds("Status", 0x2780660)),
    ("sign a vote", ONE, 0x2786530, 145, [DIGEST, KEY]),
]
prior.FUNCTIONS = FUNCTIONS
WANT = {(pattern, size): [] for _, pattern, _, size, _ in FUNCTIONS}
for _, pattern, _, size, edges in FUNCTIONS:
    WANT[pattern, size].append(edges)


def pick(objects, pattern, size):
    """The one function of this name and size. Two instances of `sign` have the same size and differ in the
    value they drop, so every candidate has to fit exactly one row of the table."""
    found = {}
    for obj in objects:
        for name, kind, index, value, n in obj.syms:
            if kind == 2 and index and value == 0 and n == size and re.search(pattern, name):
                rows = list(obj.relocs(index))
                fits = [i for i, edges in enumerate(WANT[pattern, size])
                        if len(edges) == len(rows) and all(e[0] in r[3] for e, r in zip(edges, rows))]
                check(len(fits) == 1 and fits[0] not in found, (pattern, size, name))
                found[fits[0]] = name, obj.body(index), rows
    check(len(found) == len(WANT[pattern, size]), (pattern, size, len(found)))
    return found


def analyze(target, objects, role, pattern, start, size, edges):
    row = next(i for i, e in enumerate(WANT[pattern, size]) if e is edges)
    base.pick = lambda o, p, n: pick(o, p, n)[row]
    return original(target, objects, role, pattern, start, size, edges)


original, base.analyze = base.analyze, analyze


def control(target):
    """With two codegen units the timeout pair must not reproduce."""
    sizes = {name: n for obj in prior.build(2) for name, kind, index, value, n in obj.syms
             if kind == 2 and index and value == 0}
    timeout = [n for name, n in sizes.items() if re.search(r"4node5State12send_timeout17h", name)]
    signs = sorted(n for name, n in sizes.items() if re.search(ONE, name))
    check(timeout and timeout != [722] and 330 not in signs, ("two-unit control", timeout, signs))
    return dict(codegen_units=2, send_timeout=timeout, sign=signs)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = prior.facts(target)
    records, code = prior.rebuild(target)
    check((records, code) == prior.rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, builds=[prior.UPSTREAM, prior.NODE],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, control=control(target), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 signing, vote admission and certificate steps, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two builds, two-unit control differs")


if __name__ == "__main__":
    main()
