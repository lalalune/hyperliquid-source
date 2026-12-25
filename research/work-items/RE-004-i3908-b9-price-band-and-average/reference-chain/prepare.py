"""Build a disposable integration copy. Preserve all historical inputs."""
from pathlib import Path
import shutil

here = Path(__file__).resolve().parent
dst = Path("work/i3908/reference/harness")
shutil.copytree(here.parent / "harness", dst, dirs_exist_ok=True)
src = dst / "l1/src"
band = src / "band.rs"
s = band.read_text()
a, b = s.index("/// Boundary"), s.index("/// Target")
band.write_text(s[:a] + "use crate::spot_meta::reference_px;\n\n" + s[b:])
# Preserve observed track_caller coordinates without committing empty lines.
spot = src / "spot_meta.rs"
lines = spot.read_text().splitlines()
lines[115:120] = [
    "use crate::convert::TokenInfo;",
    "#[inline]",
    "fn row(meta: &SpotMeta, i: usize) -> &TokenInfo {",
    "    meta.token_infos.get(i)." + "    unwrap()",
    "}",
]
lines.extend([""] * (1052 - len(lines)))
lines.extend([
    "#[inline]",
    "fn precision(meta: &SpotMeta, base: usize) -> u8 {",
    "        row(meta, 0).wei_decimals - row(meta, base).sz_decimals",
    "}",
])
lines.extend([""] * (1071 - len(lines)))
lines.extend([
    "#[inline(never)]",
    "pub fn reference_px(meta: &SpotMeta, base: usize) -> u64 {",
    "    10u64.checked_pow(u32::from(precision(meta, base))).".ljust(68) + "unwrap()",
    "}",
])
spot.write_text("\n".join(lines) + "\n")
