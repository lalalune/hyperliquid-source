"""Rebuild probe.rs and compare the #115 staking delegator summary at 0x3c3ae00.

Reuses the RE-008 staking batch-1 rlib verifier (double build, relocation
binding, byte, destination and source negative controls). dlg.rs is built
first as its own crate, so the delegated total is called through the GOT.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require
PLT32, GOTPCREL = base.PLT32, base.GOTPCREL

FLAGS = [
    "--edition=2024",
    "--crate-type=rlib",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Crelocation-model=pic",
]
NAME = "delegator_summary"
MEMCMP, DELEGATED_SLOT, DELEGATED = 0x64DFB50, 0x64E7980, 0x4221A90
PENDING_SEARCH, BALANCE_SEARCH = 0x4557AD0, 0x4556850

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = {
    NAME: (0x3C3AE00, 0x3C3B2AE, [
        (0x73, GOTPCREL, "memcmp", MEMCMP, "memcmp, pending summary tree lookup"),
        (0x128, PLT32, "", PENDING_SEARCH, "ring search, pending summaries"),
        (0x1C3, GOTPCREL, "memcmp", MEMCMP, "memcmp, balance tree lookup"),
        (0x2A5, PLT32, "", PENDING_SEARCH, "ring search, pending summaries (second lookup)"),
        (0x313, PLT32, "", BALANCE_SEARCH, "ring search, balances"),
        (0x388, GOTPCREL, "memcmp", MEMCMP, "memcmp, pending summary tree lookup (second)"),
        (0x458, GOTPCREL, "delegated_wei", DELEGATED_SLOT, "delegated total 0x4221a90 through the GOT"),
    ]),
}
base.SOURCE_CONTROLS = [
    (NAME, "undelegated,", "undelegated: state.available(user),"),
    (NAME, "pub date: std::num::NonZeroI32,", "pub date: i32,"),
    (NAME, "balance.saturating_sub(pending)", "balance.wrapping_sub(pending)"),
    (NAME, "map_or(0, |p| p.wei)", "map_or(0, |p| p.count)"),
]


def build(source):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "dlg.rs").write_text((HERE / "dlg.rs").read_text())
        (folder / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-name=dlg", "dlg.rs", "-o", "libdlg.rlib"],
                       cwd=folder, check=True, capture_output=True, text=True)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-name=p", "--extern", "dlg=libdlg.rlib",
                        "probe.rs", "-o", "libp.rlib"], cwd=folder, check=True, capture_output=True, text=True)
        objects = [base.Object(m) for m in base.members((folder / "libp.rlib").read_bytes())]
    hits = [h for h in (o.function(NAME) for o in objects) if h]
    require(len(hits) == 1, f"one definition of {NAME}, got {len(hits)}")
    return {NAME: hits[0]}


GOT_OPCODES = (b"\xff\x15", b"\x48\x8b\x2d", b"\x4c\x8b\x2d")  # call [rip], mov rbp/r13, [rip]


def check_bindings(name, target, relocations):
    """Like batch 1, but a GOT slot may also be loaded into rbp or r13 and called later."""
    start, _, plan = base.FUNCTIONS[name]
    require(len(relocations) == len(plan), f"{name} relocation count")
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, plan):
        require((at, kind, addend) == (offset, want, -4) and fragment in symbol, f"{name} relocation")
        if kind == PLT32:
            require(target[at - 1:at] == b"\xe8", f"{name} opcode")
        else:
            require(any(target[at - len(o):at] == o for o in GOT_OPCODES), f"{name} opcode")
        require(start + at + 4 + base.struct.unpack_from("<i", target, at)[0] == address, f"{name} destination")


base.build = build
base.check_bindings = check_bindings

if __name__ == "__main__":
    require(base.Node().relative(DELEGATED_SLOT) == DELEGATED, "GOT slot 0x64e7980 holds 0x4221a90")
    base.main()
