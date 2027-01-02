#!/usr/bin/env python3
"""Write lock_id.rs, lib.rs and driver.rs of the probe into OUT (argument 1)."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = HERE.parents[2]


def lock_source():
    """lock_id.rs of the lock-snapshot inputs with the probe changes applied."""
    source = (ITEMS/"RE-001-node115-foundation-lock-snapshot/integration/inputs/lock_id.rs").read_text(encoding="utf-8")
    for prefix in ["let stack = ", "let stack = HELD.with(|held| "]:
        before = prefix+"held.borrow().clone()"
        assert source.count(before) == 1, before
        source = source.replace(before, prefix+"held.borrow().as_slice().to_vec()")
    capture = "    fn capture(_: bool, _: Vec<LockOrderingViolation>) {}"
    assert source.count(capture) == 1
    return source.replace(capture, "    "+chr(35)+"[inline]\n"+capture)


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    (out/"lock_id.rs").write_text(lock_source(), encoding="utf-8")
    lib = (ITEMS/"RE-001-node115-foundation-lock-worker/lib.rs").read_text(encoding="utf-8")
    lib = lib.replace("../../../src/node115-base/src/lock_id.rs", "lock_id.rs")
    (out/"lib.rs").write_text(lib.replace("../../../src/", str((ROOT/"src").resolve())+"/"), encoding="utf-8")
    driver = (ITEMS/"RE-001-node115-foundation-lock-scopes/driver.rs").read_text(encoding="utf-8")
    needle = "    let owned ="
    assert driver.count(needle) == 1
    driver = driver.replace(needle, "    chans::drive2(id, x, a);\n"+needle)
    (out/"driver.rs").write_text(driver+(HERE/"scope.rs").read_text(encoding="utf-8"), encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
