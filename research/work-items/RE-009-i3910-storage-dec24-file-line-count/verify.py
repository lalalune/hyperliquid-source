"""RE-009 #3910: base::fu line count 0x1500e50 of node #115.

  verify.py --check       committed body against the target FDE, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean rustc 1.95.0 builds, each under an empty CARGO_HOME, both equal to
                          the committed outputs; source controls that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The build and the checks are those of RE-009-i3910-storage-dec24-shell-files, run on this packet's harness.
The target is parsed as data and never executed. The body stays unlinked: destinations are checked, not placed.
"""
import importlib.util
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "shell_files_verify", HERE.parent / "RE-009-i3910-storage-dec24-shell-files/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

v.HERE, v.__doc__ = HERE, __doc__
v.WINDOWS = [dict(va=0x1500e50, symbol=r"2fu12file_n_lines$", callees={
    **v.FREE, r"6Quoter4join": 0x15b0450, r"5Shell6output$": 0x1536720, r"10format_err": 0x150d950,
    r"5ErrorINt\w+7convert4FromNt\w+5shlex10QuoteErrorE4from": 0x14cca10,
    r"5ErrorINt\w+7convert4FromNt\w+13ParseIntErrorE4from": 0x14ccb10})]
# The callee is registered by RE-012-node115-startup-output-1536720; compared here, not registered.
v.ALSO = [dict(va=0x1536720, symbol=r"5Shell6output$")]
v.CONTROLS = [("anyhow! called directly in the arm", ["neg_cold_message"], (0x1500e50,)),
              ("return instead of a tail expression", ["neg_return"], (0x1500e50,)),
              ("command output bound by its own statement", ["neg_split"], (0x1500e50,)),
              ("inline Shell::new", ["neg_inline_new"], (0x1500e50,))]
v.BITS = [(0, 0), (0x0d, 3), (0x48, 5), (0xab, 7), (0x120, 2), (0x240, 4), (0x34e, 1), (0x3c2, 6)]

if __name__ == "__main__":
    v.main()
