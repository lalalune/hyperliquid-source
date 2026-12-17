#!/usr/bin/env python3
"""RE-008 #3928: source mutants of this packet's verify.py.

Each mutant deletes one named check from a copy of verify.py; the copy must then fail (its controls are no longer
rejected by the check they target, or a control goes undetected). The copies run against the pinned ELF exactly like
verify.py and write their records to a temporary directory. Static only; the binary is never executed.

    python3 research/work-items/RE-008-node115-apply-block-height-order/mutants.py
"""

import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = (HERE / "verify.py").read_text()

MUTANTS = {  # name -> (text in verify.py, replacement)
    "record_slot_args": ('require(v == ("REC", 0), "record_slot_args"', 'require(True, "record_slot_args"'),
    "begin_dominates_dispatch": ("require(apply.dominates(BEGIN_CALL, DISPATCH_CALL), c,", "require(True, c,"),
    "begin_record_stores": ('require(fields == want, "begin_record_stores"', 'require(True, "begin_record_stores"'),
    "begin_height_every_return": ("require(rets and not begin.reach(BEGIN, {HEIGHT_STORE}) & rets, c,", "require(True, c,"),
    "apply_record_stores": ('require(not hits, "apply_record_stores"', 'require(True, "apply_record_stores"'),
    "slot_callee_0x5486610": ("require(not s_stores and not s_unknown, c,", "require(True, c,"),
    "dispatch_record_stores": ('require(not hits, "dispatch_record_stores"', 'require(True, "dispatch_record_stores"'),
    "dispatch_row_not_catch": ('require(row[0] in ("cleanup", "none"), "dispatch_row_not_catch"',
                               'require(True, "dispatch_row_not_catch"'),
    "slot_never_stored": ('require(not slot_disp, "slot_never_stored"', 'require(True, "slot_never_stored"'),
    "begin_emulation": ('require(got == want, c, f"{name}: {got} != {want}")', "pass"),
    "output_pointer_defs": ('require(reaching_defs(apply, "rax", store) == {0x5A06001}, "output_pointer_defs"',
                            'require(True, "output_pointer_defs"'),
    "output_pointer_flow": ('require(fa.state[store][0].get("rax") == ("OUT", 0), "output_pointer_flow"',
                            'require(True, "output_pointer_flow"'),
    "output_words_empty_form": ('require(empty == {0: 0, 8: 8, 0x10: 0}, c, f"empty form {empty}")', "pass"),
    "serial_staging_defs": ('require(defs == want, c, f"reaching definitions', 'require(True, c, f"reaching definitions'),
    "serial_staging_base": ('require(bases == {"SP"}, c, f"copy block bases {bases}")', "pass"),
    "witness": ('res["witness_instructions"] = witness(img)', 'res["witness_instructions"] = len(WITNESS)'),
}


def main():
    survived = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, (old, new) in MUTANTS.items():
            if SOURCE.count(old) != 1:
                raise SystemExit(f"{name}: anchor text not found exactly once")
            text = SOURCE.replace(old, new)
            text = text.replace("HERE = Path(__file__).resolve().parent", f"HERE = Path({str(HERE)!r})")
            text = text.replace('RECORDS = HERE / "records.json"', f"RECORDS = Path({str(Path(tmp) / name)!r} + '.json')")
            path = Path(tmp) / f"mutant_{name}.py"
            path.write_text(text)
            run = subprocess.run([sys.executable, "-B", str(path), "--write"], capture_output=True, text=True)
            last = (run.stderr.strip().splitlines() or ["(no error)"])[-1]
            verdict = "killed" if run.returncode else "SURVIVED"
            print(f"{name}: {verdict}: {last[:140]}")
            if not run.returncode:
                survived.append(name)
    print(f"{len(MUTANTS) - len(survived)}/{len(MUTANTS)} mutants killed")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
