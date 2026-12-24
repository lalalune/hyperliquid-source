#!/usr/bin/env python3
"""Negative controls for verify.py: rebuild probe/ with one setting changed and report the from_iter_in_place
size and how many non-relocation bytes equal node #115 0x5960e20. The captured binary is only read."""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify  # noqa: E402

CASES = (
    ("recipe (import-instr-limit 160)", ["-Cllvm-args=-import-instr-limit=160"], {}),
    ("default import limit (100)", [], {}),
    ("import-instr-limit 120", ["-Cllvm-args=-import-instr-limit=120"], {}),
    ("opt-level 2, default limit", [], {"CARGO_PROFILE_RELEASE_OPT_LEVEL": "2"}),
)


def main():
    image = verify.Image(verify.TARGET)
    start, end = verify.WINDOWS[0][1], verify.WINDOWS[0][2]
    target = image.read(start, end - start)
    status = 0
    for name, flags, env in CASES:
        verify.FLAGS = flags
        saved = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            with tempfile.TemporaryDirectory(prefix="assets-collect-case-") as tmp:
                found = verify.collect(verify.build(Path(tmp)))
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        bodies = found.get("collect", [])
        if not bodies:
            print("%-34s from_iter_in_place not emitted" % name)
            continue
        code, rows, _ = bodies[0]
        if len(code) != len(target):
            print("%-34s %d bytes (target %d)" % (name, len(code), len(target)))
            continue
        c = verify.compare(code, target, rows)
        print("%-34s %d bytes, %d of %d equal outside the relocation fields" % (
            name, len(code), c["equal_non_relocation_bytes"], len(code) - c["relocation_bytes"]))
    return status


if __name__ == "__main__":
    sys.exit(main())
