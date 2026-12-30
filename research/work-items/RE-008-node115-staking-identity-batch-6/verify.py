#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 per-validator stake rows.

Uses the verifiers of batches 1 to 4. This function was inlined across crates
by ThinLTO, so the probe is built that way and read before the final link.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_4", HERE.parent / "RE-008-node115-staking-identity-batch-4/verify.py")
batch_4 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_4)
base = batch_4.base
require = base.require

NAME, SYMBOL = "stake_rows", "SpecFromIterNested"
PC32, PLT32, GOTPCREL = 2, base.PLT32, base.GOTPCREL
batch_4.OPCODES[PC32] = [b"\x48\x8d\x35"]  # lea rsi
MALLOC, HANDLE_ERROR, RESUME = 0x64DF480, 0x64DF498, 0x63F0A50
SUM_AT = 0x647A6E0

base.HERE = HERE
base.FLAGS = ["--edition=2024", "--crate-type=cdylib", "--crate-name=p", "-Copt-level=3",
              "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps"]
base.FUNCTIONS = {
    NAME: (0x3DD9480, 0x3DD99D3, [
        (0x7E, PLT32, "tree_step", 0x37C5530, "B-tree iterator step, first row (contract)"),
        (0x158, PC32, ".data.rel.ro", SUM_AT, "caller location, staking.rs:325:64"),
        (0x162, PLT32, "saturating_sum", 0x4351DE0, "saturating sum, batch 1 (contract)"),
        (0x1F1, GOTPCREL, "handle_error", HANDLE_ERROR, "capacity overflow"),
        (0x20D, GOTPCREL, "_rjem_malloc", MALLOC, "allocate the rows"),
        (0x326, PLT32, "tree_step", 0x37C5530, "B-tree iterator step (contract)"),
        (0x413, PC32, ".data.rel.ro", SUM_AT, "caller location, staking.rs:325:64"),
        (0x418, PLT32, "saturating_sum", 0x4351DE0, "saturating sum, batch 1 (contract)"),
        (0x4B8, PLT32, "do_reserve_and_handle", 0x43BD910, "grow the rows"),
        (0x525, GOTPCREL, "handle_error", HANDLE_ERROR, "allocation failure"),
        (0x547, GOTPCREL, "_rjem_sdallocx", base.SDALLOCX_SLOT, "release rows while unwinding"),
        (0x54F, PLT32, "_Unwind_Resume", RESUME, "resume unwinding")]),
}
# Source edits that must stop the function from matching.
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("pub type ValidatorKey = [u8; 32];", "pub type ValidatorKey = [u8; 40];"),
    ("    other: Address,\n", "    other: [u8; 28],\n"),
    ("(*key, saturating_sum(validator.stakes.values()))", "(*key, saturating_sum(validator.stakes.values()) / 2)"),
    ("Self::Small(r) => r.size_hint()", "Self::Small(_) => (0, None)"),
    ("Self::Large(r) => r.size_hint()", "Self::Large(_) => (0, None)"),
    ("#[track_caller]\nfn saturating_sum", "fn saturating_sum"),
]]


def build(source):
    """The one ThinLTO object that defines the collected vector constructor."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "probe.rs", "-o", "lib.so"], cwd=folder,
                       check=True, capture_output=True, text=True)
        objects = [base.Object(p.read_bytes()) for p in sorted(folder.glob("lib.p.*.rcgu.o"))
                   if "no-opt" not in p.name]
    hits = [(o, s[0]) for o in objects for s in o.symbols if s[1] == 2 and s[2] and SYMBOL in s[0]]
    require(len(hits) == 1, f"one definition of {NAME}")
    found, symbol = hits[0]
    return {NAME: found.function(symbol)}


base.build = build


def check_data(node):
    """Source location and dynamic slots named by the plan."""
    length, *place = struct.unpack("<QII", node.read(SUM_AT + 8, 16))
    require(place == [325, 64], "location")
    require(node.read(node.relative(SUM_AT), length) == b"l1/src/staking.rs", "file")
    require(node.relative(MALLOC) == 0x6355830 and node.relative(HANDLE_ERROR) == 0x141E264, "slots")


if __name__ == "__main__":
    check_data(base.Node())
    base.main()
