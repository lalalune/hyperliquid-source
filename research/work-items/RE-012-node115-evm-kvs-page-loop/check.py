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


class _Harness:
    """The shared harness for this packet only. The page loop reads two lazy statics at several offsets
    (value, data word and Once state; #115 0x64f0190/0x64f0198/0x64f01a8 and 0x64f01c0/0x64f01d8), so a data
    binding is keyed by symbol and addend: one node address per (symbol, offset) and one (symbol, offset) per
    address. Other packets keep the shared rule."""

    def __init__(self, inner):
        self._inner = inner

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def match(self, node, start, fn):
        m = self._inner.match(node, start, fn)
        if m:
            addend = {r["offset"]: r["addend"] for r in fn.relocations}
            for b in m["bindings"]:
                off = b["offset"] if isinstance(b["offset"], int) else int(b["offset"], 16)
                if b["kind"] == 2 and "literal" not in b and "jump_table" not in b and addend.get(off, -4) != -4:
                    b["symbol"] = "%s%+d" % (b["symbol"], addend[off] + 4)
            m["consistent"] = self._inner.consistent(m["bindings"])
        return m


check.harness = _Harness(check.harness)

if __name__ == "__main__":
    check.main()
