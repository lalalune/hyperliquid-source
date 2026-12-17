#!/usr/bin/env python3
"""Compare the text amount handler of node #115 with rebuilt Rust."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("text_amount_base", ITEMS / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d = base.d
PLT, GOT = base.PLT, base.GOT

# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x23989e0: ("send", "5probe4send", [
        ("parse", GOT, (0x64e50c0, 0x44c83f0)), ("5probe5owner", PLT, 0x2c00d20),
        ("7callees7account", PLT, 0x2a8a770), ("7callees5inner", PLT, 0x2c037a0)]),
}

# The shared check() and main() use these.
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY, base.COPIES = HERE, ("send.rs",), TARGETS, {}, {}
check = base.check

if __name__ == "__main__":
    base.main()
