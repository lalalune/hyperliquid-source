from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_third_party_notices_cover_every_src_vendor_tree():
    # Every published-package vendor tree under src/ must have a
    # licensing row; the hl-node row must not claim only two packages
    # when the tree holds 35.
    text = (ROOT / "THIRD_PARTY_NOTICES.md").read_text()
    for tree in (
        "src/global-constants/vendor/",
        "src/node115-assets/vendor/",
        "src/node115-evm-rpc-expensive-call-limiter/vendor/",
        "src/node115-risk-outcome-rmp/vendor/",
        "src/node115-risk-question-entry/vendor/",
    ):
        assert f"`{tree}`" in text, tree
    assert "rust_decimal 1.36.0 and arrayvec 0.7.9 for the offline" not in text
