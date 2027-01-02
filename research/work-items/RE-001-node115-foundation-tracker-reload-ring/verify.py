"""RE-001 #3906: FileModTimeTracker<FirewallIps>::reload_if_changed 0x2c7e9d0 and 0x57d27d0 of node #115.

  verify.py --check       committed bodies against the target FDEs, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean offline cargo builds (rustc 1.95.0), each under an empty CARGO_HOME, both
                          equal to the committed outputs; a source control that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The checks are those of RE-009-i3910-storage-dec24-shell-files. All crates come from this packet or from src/*/vendor.
The program is never linked. The target is parsed as data and never executed. The bodies stay unlinked:
destinations are checked, not placed.
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "shell_files_verify", HERE.parent / "RE-009-i3910-storage-dec24-shell-files/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
TRIPLE = "x86_64-unknown-linux-gnu"


def build(cfg):
    with tempfile.TemporaryDirectory() as tmp:
        flags = ["-Clinker=true", "-Csave-temps", "-Csymbol-mangling-version=v0", "-Awarnings",
                 f"--remap-path-prefix={v.ROOT}=/w", *(x for c in cfg for x in ("--cfg", c))]
        env = dict(os.environ, CARGO_HOME=f"{tmp}/home", CARGO_TARGET_DIR=f"{tmp}/target",
                   CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
        r = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
                           cwd=HERE / "harness/app", env=env, capture_output=True, text=True)
        v.fp.check(r.returncode == 0, "cargo failed: " + r.stderr[-1500:])
        v.fp.check(not (Path(tmp) / "home/registry").exists(), "a registry crate was used")
        deps = Path(tmp) / "target" / TRIPLE / "release/deps"
        objs = [o.read_bytes() for o in sorted(deps.glob("tracker_harness-*.rcgu.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in v.named(v.fp.Obj(o)).functions()
                if "FileModTimeTracker" in f[0] or "7loaders" in f[0]]


def symbol(value):
    import re
    return r"^_RNvM\w+18FileModTimeTracker\w+" + re.escape(value) + r"E17reload_if_changed"


CALLEES = {r"3Utc3now": 0x1629690, r"7Cadence4tick": 0x154ce40, r"13modified_time": 0x15027d0,
           r"8boundary6report": 0x150b310, r"^_rjem_sdallocx$": 0x635de30}
DOCUMENT = v.document


def document(recs, blob):
    """The shared record with the settings of this packet's cargo build (harness/app/Cargo.toml)."""
    return dict(DOCUMENT(recs, blob), flags=["cargo build --release --target " + TRIPLE, *v.fp.FLAGS[:3], "-Csymbol-mangling-version=v0",
                                             "-Awarnings", "-Clto=thin", "-Ccodegen-units=10"])


v.HERE, v.__doc__, v.build, v.document = HERE, __doc__, build, document
v.WINDOWS = [
    dict(va=0x2c7e9d0, symbol=symbol("11FirewallIps"), callees={
        **CALLEES, r"14read_from_file": 0x26a3cb0, r"IntoIter\w+10dying_next": 0x244c5a0}),
    dict(va=0x57d27d0, symbol=symbol("11FirewallIps"), callees={
        **CALLEES, r"14read_from_file": 0x50dc3d0, r"IntoIter\w+10dying_next": 0x51e3a10})]
# Equal in the same build; registered by other packets, so compared here and not registered.
v.ALSO = [dict(va=0x2c7f100, symbol=r"7loaders12firewall_ips$"), dict(va=0x57d2f80, symbol=symbol("12GossipConfig")),
          dict(va=0x57d3500, symbol=symbol("15ValidatorConfig")), dict(va=0x57d37c0, symbol=symbol("11LatencyJail"))]
v.CONTROLS = [("the gate test is opaque to the caller", ["neg_opaque_tick"], (0x2c7e9d0, 0x57d27d0))]
v.BITS = [(0, 0), (0x17, 3), (0x44, 1), (0x130, 5), (0x1f0, 7), (0x268, 2), (0x3a4, 4), (0x470, 6)]

if __name__ == "__main__":
    v.main()
