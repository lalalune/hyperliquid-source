from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_node115_risk_spot_keyed_refresh_vendor_tree_is_byte_preserved():
    # Sibling crates with vendor trees (node115-base, node115-db, ...)
    # pin them with a local .gitattributes; the root file only covers
    # node-runtime, net-utils and node115-risk-spot-hold-release.
    # Without it, the root "* text=auto eol=lf" rule can rewrite line
    # endings in these published Cargo packages on checkout/commit.
    ga = ROOT / "src/node115-risk-spot-keyed-refresh/.gitattributes"
    assert ga.is_file(), "vendor tree has no byte-preservation attributes"
    assert "vendor/** -text -filter" in ga.read_text()
