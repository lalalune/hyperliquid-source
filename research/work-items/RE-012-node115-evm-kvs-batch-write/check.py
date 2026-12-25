"""Rebuild the harness of this packet and compare with node #115, with the checker of RE-001-node115-unit-sweep.

Usage: check.py --out DIR [--write] [--register]
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("unit_sweep_check", HERE.parent / "RE-001-node115-unit-sweep/check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
check.HERE, check.REL = HERE, HERE.relative_to(check.ROOT).as_posix()

_constants = check.constants


def constants(*args):
    """Path dependencies under src/ are compiled from absolute paths: keep their panic locations
    repository-relative, so that records.json does not depend on where the checkout lives."""
    out = _constants(*args)
    for k in out:
        if "location" in k and "/src/" in k["location"] and not k["location"].startswith("src/"):
            k["location"] = re.sub(r"^.*?/(src/[^/]+/src/)", r"\1", k["location"])
    return out


check.constants = constants

if __name__ == "__main__":
    check.main()
