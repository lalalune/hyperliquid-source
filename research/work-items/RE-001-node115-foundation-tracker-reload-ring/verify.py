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

EXPECTED_OFFLINE_LOG_EXACT = ['OK 0x2c7e9d0 1207 B, 1099 non-relocation bytes equal, 1099 raw-equal, 27 relocations', '    offset=37 destination=0x64e0990 got=0x1629690 registered=node115-thinlto-1629690', '    offset=49 destination=0x64e0008 got=0x154ce40 registered=node115-fp-ip-154ce40', '    offset=82 destination=0x64e0a10 got=0x15027d0 registered=node115-fp-foundation-modified-time-15027d0', '    offset=199 destination=0x26a3cb0 registered=node115-fp-base-file-reader-26a3cb0', '    offset=276 destination=0x2b7bf20 unchecked_data=True', '    offset=298 destination=0x64dfc28 got=0x1457050 registered=node115-rateconfig-1457050', '    offset=310 destination=0x432625 equal_data_bytes=45', '    offset=349 destination=0x2600610 unchecked_data=True', '    offset=364 destination=0x43b857 equal_data_bytes=2', '    offset=386 destination=0x64e0b18 got=0x150b310 registered=node115-i3906-dec24-w14-150b310', '    offset=637 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=713 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=758 destination=0x244c5a0 registered=node115-w20-sysroot-mono-244c5a0', '    offset=785 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=837 destination=0x244c5a0 registered=node115-w20-sysroot-mono-244c5a0', '    offset=922 destination=0x64f01d8 unchecked_data=True', '    offset=1021 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=1030 destination=0x64f01c0 unchecked_data=True', '    offset=1052 destination=0x64f01d8 unchecked_data=True', '    offset=1059 destination=0x63fe250 unchecked_data=True', '    offset=1066 destination=0x63fe278 unchecked_data=True', '    offset=1082 destination=0x64df9f0 got=0x5c87d50 registered=node115-std-5c87d50', '    offset=1108 destination=0x63f0a50 registered=None', '    offset=1120 destination=0x63f0a50 registered=None', '    offset=1163 destination=0x63f0a50 registered=None', '    offset=1169 destination=0x64df4c0 got=0x1680cab registered=node115-std-1680cab', '    offset=1203 destination=0x63f0a50 registered=None', 'OK 0x57d27d0 1207 B, 1099 non-relocation bytes equal, 1120 raw-equal, 27 relocations', '    offset=37 destination=0x64e0990 got=0x1629690 registered=node115-thinlto-1629690', '    offset=49 destination=0x64e0008 got=0x154ce40 registered=node115-fp-ip-154ce40', '    offset=82 destination=0x64e0a10 got=0x15027d0 registered=node115-fp-foundation-modified-time-15027d0', '    offset=199 destination=0x50dc3d0 registered=node115-fp-base-file-reader-50dc3d0', '    offset=276 destination=0x57b97a0 unchecked_data=True', '    offset=298 destination=0x64dfc28 got=0x1457050 registered=node115-rateconfig-1457050', '    offset=310 destination=0x432625 equal_data_bytes=45', '    offset=349 destination=0x582a220 unchecked_data=True', '    offset=364 destination=0x43b857 equal_data_bytes=2', '    offset=386 destination=0x64e0b18 got=0x150b310 registered=node115-i3906-dec24-w14-150b310', '    offset=637 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=713 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=758 destination=0x51e3a10 registered=node115-w20-sysroot-mono-51e3a10', '    offset=785 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=837 destination=0x51e3a10 registered=node115-w20-sysroot-mono-51e3a10', '    offset=922 destination=0x64f01d8 unchecked_data=True', '    offset=1021 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=1030 destination=0x64f01c0 unchecked_data=True', '    offset=1052 destination=0x64f01d8 unchecked_data=True', '    offset=1059 destination=0x63fe250 unchecked_data=True', '    offset=1066 destination=0x63fe278 unchecked_data=True', '    offset=1082 destination=0x64df9f0 got=0x5c87d50 registered=node115-std-5c87d50', '    offset=1108 destination=0x63f0a50 registered=None', '    offset=1120 destination=0x63f0a50 registered=None', '    offset=1163 destination=0x63f0a50 registered=None', '    offset=1169 destination=0x64df4c0 got=0x1680cab registered=node115-std-1680cab', '    offset=1203 destination=0x63f0a50 registered=None', 'CHECK OK: {"windows": 2, "bytes": 2414, "relocations": 54}', 'NEGATIVE 0x2c7e9d0 bit 0 at +0x0 rejected: FAIL: 0x2c7e9d0: non-relocation differences at [0]', 'NEGATIVE 0x2c7e9d0 bit 3 at +0x17 rejected: FAIL: 0x2c7e9d0: non-relocation differences at [23]', 'NEGATIVE 0x2c7e9d0 bit 1 at +0x44 rejected: FAIL: 0x2c7e9d0: non-relocation differences at [68]', 'NEGATIVE 0x2c7e9d0 bit 5 at +0x130 rejected: FAIL: 0x2c7e9d0: non-relocation differences at [304]', 'NEGATIVE 0x2c7e9d0 bit 7 at +0x1f0 rejected: FAIL: 0x2c7e9d0: non-relocation differences at [496]', 'NEGATIVE 0x2c7e9d0 bit 2 at +0x268 rejected: FAIL: 0x2c7e9d0: non-relocation differences at [616]', 'NEGATIVE 0x2c7e9d0 bit 4 at +0x3a4 rejected: FAIL: 0x2c7e9d0: non-relocation differences at [932]', 'NEGATIVE 0x2c7e9d0 bit 6 at +0x470 rejected: FAIL: 0x2c7e9d0: non-relocation differences at [1136]', 'NEGATIVE 0x57d27d0 bit 0 at +0x0 rejected: FAIL: 0x57d27d0: non-relocation differences at [0]', 'NEGATIVE 0x57d27d0 bit 3 at +0x17 rejected: FAIL: 0x57d27d0: non-relocation differences at [23]', 'NEGATIVE 0x57d27d0 bit 1 at +0x44 rejected: FAIL: 0x57d27d0: non-relocation differences at [68]', 'NEGATIVE 0x57d27d0 bit 5 at +0x130 rejected: FAIL: 0x57d27d0: non-relocation differences at [304]', 'NEGATIVE 0x57d27d0 bit 7 at +0x1f0 rejected: FAIL: 0x57d27d0: non-relocation differences at [496]', 'NEGATIVE 0x57d27d0 bit 2 at +0x268 rejected: FAIL: 0x57d27d0: non-relocation differences at [616]', 'NEGATIVE 0x57d27d0 bit 4 at +0x3a4 rejected: FAIL: 0x57d27d0: non-relocation differences at [932]', 'NEGATIVE 0x57d27d0 bit 6 at +0x470 rejected: FAIL: 0x57d27d0: non-relocation differences at [1136]', 'NEGATIVE relocation shifted by one byte rejected: FAIL: 0x2c7e9d0: non-relocation differences at [37]', 'SELF-TEST OK: 16 bit controls, 14 E8/E9 destinations at FDE starts', 'ALSO EQUAL 0x2c7f100 595 B, 23 relocations (not registered here)', 'ALSO EQUAL 0x57d2f80 795 B, 23 relocations (not registered here)', 'ALSO EQUAL 0x57d3500 694 B, 21 relocations (not registered here)', 'ALSO EQUAL 0x57d37c0 632 B, 20 relocations (not registered here)', 'NEGATIVE source control (the gate test is opaque to the caller) 0x2c7e9d0 rejected: FAIL: 0x2c7e9d0: compiled 1176 B, FDE 1207 B', 'NEGATIVE source control (the gate test is opaque to the caller) 0x57d27d0 rejected: FAIL: 0x57d27d0: compiled 1176 B, FDE 1207 B', 'REBUILD OK: two identical builds, 0 registry crates']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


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
    return r"^_RNvM\w+18FileModTimeTracker\w+" + value + r"E17reload_if_changed"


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
