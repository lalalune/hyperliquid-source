#!/usr/bin/env python3
"""Source-mutation check for verify.py (RE-012 builder packet, review fix).

Each mutant disables one check family (or one part of it) in a temporary copy of
verify.py next to the original. `verify.py --controls` must then fail with a misclassified
control (one that only the disabled family rejects is now accepted); any other
failure counts as an error. The unmutated
verifier must pass. Output: one line per mutant with the first failure.

    python3 mutants.py            # about 40 s per mutant, four at a time
"""
import concurrent.futures
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = (HERE / "verify.py").read_text()

# name: (exact source text, replacement)
MUTANTS = {
    "S1 STRAIGHT = []": ("\nBRANCH_SOURCES = [", "\nSTRAIGHT = []\nBRANCH_SOURCES = ["),
    "S2 BRANCH_SOURCES = []": ("\n# Complete rsp-relative store censuses", "\nBRANCH_SOURCES = []\n# Complete rsp-relative store censuses"),
    "S4 RIP target-content checks skipped": ('            run("rip." + entry[2], rip_entry, *entry)', "            pass"),
    "S5 vtable trailer constants skipped": (
        '            run("vtables.slots" if i < 7 else "vtables.trailer", vtable_slot, vt, i, value)',
        '            if i < 7:\n                run("vtables.slots", vtable_slot, vt, i, value)'),
    "S8 census counts only E8": ("r.bytes[0] in (0xE8, 0xE9)", "r.bytes[0] == 0xE8"),
    "S7 facts compare mnemonics only": (
        "require(text(rows[address]) == expected,", "require((expected + ' ').startswith(rows[address].mnemonic + ' '),"),
    "register path writes skipped": ('            require(not hit, f"{name}: {a:#x} writes', '            require(True or hit, f"{name}: {a:#x} writes'),
    "dominance skipped": ("    require(not reach(rows, entry, {start}) & set(uses),", "    require(True,"),
    "calls do not clobber caller-saved registers": ('    if row.mnemonic == "call":\n        names |=', '    if False:\n        names |='),
    "linear acceptor registers skipped": ('        run("registers.linear", registers_linear, *entry)', "        pass"),
    "store censuses skipped": ('        run("stores", stores, *entry)', "        pass"),
    "untouched checks skipped": ('        run("untouched", untouched, *entry)', "        pass"),
    "member censuses skipped": ('        run("members", members, *entry)', "        pass"),
    "RELATIVE census skipped": ('    run("relative_census", relative_census)', "    pass"),
    "Location fields skipped": ('    run("location", location)', "    pass"),
    "dispatch table skipped": ('    run("table", table)', "    pass"),
    "FDE extents skipped": ('    run("fde", fde_extents)', "    pass"),
}


def run(name, old, new):
    if name is None:
        path = HERE / "verify.py"
    else:
        if SOURCE.count(old) != 1:
            return name, "ERROR", f"mutation site occurs {SOURCE.count(old)} times"
        path = HERE / f"_mutant_{abs(hash(name)) % 10**8}.py"
        path.write_text(SOURCE.replace(old, new))
    try:
        proc = subprocess.run([sys.executable, str(path), "--controls"], capture_output=True, text=True)
    finally:
        if name is not None:
            path.unlink()
    lines = (proc.stderr.strip() or proc.stdout.strip()).splitlines()
    last = lines[-1] if lines else ""
    if proc.returncode == 0:
        return name, "passes", last[:200]
    # Killed only when the baseline checks still pass and a control flips.
    killed = "controls misclassified" in last or "families without a sole control" in last
    return name, "killed" if killed else "ERROR", last[:200]


def main():
    jobs = [(None, None, None)] + [(name, old, new) for name, (old, new) in MUTANTS.items()]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda job: run(*job), jobs))
    bad = []
    for name, status, detail in results:
        label = name or "unmutated verify.py"
        print(f"{label}: {status}: {detail}")
        if status != ("passes" if name is None else "killed"):
            bad.append(label)
    print("mutants killed:", sum(1 for n, s, _ in results if n and s == "killed"), "/", len(MUTANTS))
    if bad:
        raise SystemExit(f"unexpected results: {bad}")
    print("OK")


if __name__ == "__main__":
    main()
