"""Compare the rebuilt perpDexLimits result destructor with node 115 FDE 0x29e4f80. Static; runs no node code."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rebuild_match import Spec, main  # noqa: E402

DROP = r"drop_in_place.*Result.*Option.*Limits.*ActionError"
SPEC = Spec(
    packet=HERE,
    package="perp_dex_limits_result",
    targets=[(0x29E4F80, DROP)],
    anchors={r"^_rjem_sdallocx": 0x64DF4A0,
             r"drop_in_place[$]LT[$]myinner[.][.]error[.][.]ActionError[$]GT": 0x29EC3C0,
             r"btree.*IntoIter.*dying_next": 0x2441210},
    callers={0x29E4F80: [0x2A44E4B, 0x2A44E66]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
