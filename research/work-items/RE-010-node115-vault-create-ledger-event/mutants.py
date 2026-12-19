#!/usr/bin/env python3
"""Review finding 2: the controls pin the conditions of the slot, deposit, wrapper, body-flag and outer checks.

Each mutant weakens one condition of verify.py in memory (the file is not changed) and runs check mode. A mutant is
killed when check mode fails: a control is no longer detected, a control fails a different condition from the one it
names, or a record changes. VM1..VM10 are the reviewer's mutants, restated on the current code; VM11 reverts the
review-finding-1 store decoding to Capstone's write flag alone; VM12 drops the argument registers from the
flow-based escapes (review finding 1 on b010bcb269). Every mutant must be killed.
"""
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent

MUTANTS = [
    ("VM1", "reg_kept: drop 'every reuse reaches the use only through the reload'",
     "\n            and not [at for at in reuse if use in reach(succ, succ[at], {reload})],", ","),
    ("VM2", "frame_store: ignore stores through registers that hold a frame address",
     "    return direct or any(off is None or overlaps(off, size, lo, hi) for off, size in local.get(ins.address, []))",
     "    return direct"),
    ("VM3", "vault_new_deposit: drop 'the move-core block is entered only from the ja past both bounds'",
     "    require(pred.get(v[\"cont\"]) == [lja.address],", "    require(True,"),
    ("VM4", "slot_paths: drop 'no address inside the slot leaves rsp'",
     "            require(not inside, where", "            require(True, where"),
    ("VM5", "slot_paths: drop 'rsp moves only by Vault::new's pushes'",
     "            require(moves <= set(pushes), where", "            require(True, where"),
    ("VM6", "slot_paths: drop 'no store over the slot on the paths'",
     "            require(not clobber, where", "            require(True, where"),
    ("VM7", "outer_word: drop the rbx keep from outer+0x11 to the first [rbx+0x40] load",
     "    reg_kept(name, body, by, succ, pred, s, \"rbx\", at[\"action\"], at[\"load\"])\n", ""),
    ("VM8", "wrapper_pass: drop 'the closure is not read before the reload'",
     "        require(not uses, name", "        require(True, name"),
    ("VM9", "body_flag: check [rsp+0xb1] instead of the flag byte [rsp+0xb0] between the spill and the reload",
     "frame_store(i, local, 0xB0, 0xB1)", "frame_store(i, local, 0xB1, 0xB2)"),
    ("VM10", "outer_constant: drop 'the store, the pointer and the closure lea lie on every path to the call'",
     "    require(len(dom) == 3, name", "    require(True, name"),
    ("VM11", "mem_writes: Capstone's write flag only (the decoding before review finding 1)",
     "        if op.access & capstone.CS_AC_WRITE or (k == 0 and ins.mnemonic not in READ_ONLY_FIRST\n"
     "                                                 and not ins.mnemonic.startswith(\"j\")):",
     "        if op.access & capstone.CS_AC_WRITE:"),
    ("VM12", "frame_escapes: ignore the argument registers at calls (review finding 1 on b010bcb269)",
     "            for carrier in ARG_REGS + (\"pushed\",):", "            for carrier in (\"pushed\",):"),
]


def main():
    path = HERE / "verify.py"
    src = path.read_text()
    rows = []
    for name, label, old, new in MUTANTS:
        if src.count(old) != 1:
            raise SystemExit("FAIL: mutant %s does not match exactly one site" % name)
        mod = types.ModuleType("verify_" + name)
        mod.__file__ = str(path)
        exec(compile(src.replace(old, new), str(path), "exec"), mod.__dict__)
        try:
            mod.run(False)
            verdict = None
        except SystemExit as err:
            verdict = str(err)
        rows.append(verdict)
        print("%-4s %-8s %s\n     %s" % (name, "killed" if verdict else "SURVIVED", label, (verdict or "")[:260]))
    if not all(rows):
        raise SystemExit("FAIL: %d mutant(s) survived" % sum(1 for v in rows if not v))
    print("ok: %d/%d mutants killed" % (len(rows), len(rows)))


if __name__ == "__main__":
    main()
