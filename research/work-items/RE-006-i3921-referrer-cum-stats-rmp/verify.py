"""Compare the rebuilt msgpack encoders of the referral cumulative stats with node 115. Static; runs no node code."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rebuild_match import Spec, main  # noqa: E402

STATS = r"Serialize.*for.*referral_types[.][.]ReferrerCumStats[$]GT[$]9serialize"
SPEC = Spec(
    packet=HERE,
    package="referral_app",
    targets=[(0x273B550, STATS), (0x273B790, STATS)],
    anchors={r"^_rjem_sdallocx": 0x64DF4A0, r"^format_amount": 0x64E5BD8, r"^_Unwind_Resume": 0x63F0A50},
    callers={0x273B550: [0x2223160], 0x273B790: [0x2292B8E]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
