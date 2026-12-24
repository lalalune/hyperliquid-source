"""RE-006 #3911. TCP listener copy of the frame reader poll, 0x2b788e0, as one whole #115 FDE.

The reader source and the checks are those of RE-006-i3911-transport-dec24-frame-poll. Only the
callers, the codegen units and the addresses differ. Same options: --self-test, --rebuild, --write.
Nothing captured or built runs.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "i3911_dec24_frame_poll_checks", HERE.parent / "RE-006-i3911-transport-dec24-frame-poll" / "verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)

START, SIZE, FORMAT = 0x2b788e0, 5454, 0x605523
LU, READ = "base/src/lu.rs", "net_utils/src/tcp/read.rs"
SHARED = ("lu/lib.rs", "wire/lib.rs", "critical/lib.rs")  # reader source used from the other packet
# Operands that differ from the first copy: functions compiled once more in the listener's units.
DROPPED = ("wire6Stream10read_exact28_",)
NAMED = {name: address for name, address in base.NAMED.items() if name not in DROPPED} | {
    "eager7destroy": 0x26a05f0, "$RF$T$u20$as$u20$core..fmt..Display": 0x24a7c50, "format_err": 0x2b41590,
    "anyhow..Error$GT$3msg": 0x2a02000, "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Di": 0x2600610,
    "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..De|#1": 0x2600690, "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..De|#2": 0x2600090,
    "DelayedFormat$LT$I$GT$": 0x2e41fb0, "Option$LT$tokio..runtime..Timer": 0x2abc7e0,
    "Timeout$LT$wire..Stream..read_exact": 0x2a9e950, "wire6Stream11read_header28_": 0x2b780d0,
    "Timeout$LT$T$GT$$u20$as$u20$core..future": 0x2b698f0,
    "drop_in_place$LT$lu..transfer$LT$|$LP$u32$C$u8": 0x2aaa0e0, "drop_in_place$LT$lu..measure$LT$|$LP$u32$C$u8": 0x2aaa730,
    "drop_in_place$LT$lu..transfer$LT$|Result$LT$usize": 0x2aa8ca0, "drop_in_place$LT$lu..measure$LT$|Result$LT$usize": 0x2aa91e0,
}
SECOND = "    black_box([second_root as *const ()]);\n"
CONTROLS = {
    "no second user": (START, [("caller/lib.rs", SECOND, "")]),
    "no reader filler": (START, [("caller/lib.rs", "    readers::keep();\n", "")]),
    "units of the first copy": (START, [("Cargo.toml", "codegen-units = 4", "codegen-units = 3")]),
    "one codegen unit": (START, [("Cargo.toml", "codegen-units = 4", "codegen-units = 1")]),
}
vars(base).update(
    HERE=HERE, FUNCTIONS=[(START, SIZE, "TCP listener frame reader poll", "wire7TcpRead10read_bytes28_")],
    NAMED=NAMED, CONTROLS=CONTROLS, FOREIGN=base.FOREIGN | {"anon.7 std": FORMAT},
    LOCATIONS={0x6447128: (LU, 35, 15), 0x6447140: (LU, 33, 16), 0x6447288: (LU, 16, 16),
               0x644afa8: (READ, 24, 77), 0x644afc0: (READ, 35, 13), 0x644afd8: (READ, 51, 47)})


class Native(base.Native):
    def facts(self):
        super().facts()
        base.require(self.im.read(FORMAT, 22) == b"%Y-%m-%dT%H:%M:%S%.3fZ", "time format")
        other = base.json.loads((HERE.parent / "RE-006-i3911-transport-dec24-frame-poll/records.json").read_text())
        root = HERE.parent / "RE-006-i3911-transport-dec24-frame-poll/source"
        for name in SHARED:
            base.require(base.sha((root / name).read_bytes()) == other["source_sha256"][name], "shared reader source")


base.Native = Native
load, verify_body, verify_constants, self_test = base.load, base.verify_body, base.verify_constants, base.self_test

if __name__ == "__main__":
    base.main()
