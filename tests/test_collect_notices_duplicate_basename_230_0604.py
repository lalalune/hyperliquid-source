"""collect-notices must not silently merge same-basename vendored crates."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_collect_notices_rejects_duplicate_crate_basename():
    script = (ROOT / "src" / "hl-node" / "collect-notices.sh").read_text()
    assert "duplicate crate directory name" in script
    # The guard runs inside the crate loop, before any licence copy for
    # that crate, so a second same-basename crate cannot overwrite the first.
    assert script.index("duplicate crate directory name") < script.index('cp "$crate/$file"')
