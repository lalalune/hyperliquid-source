from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_lru_record_drop_vendor_gitattributes():
    # Sibling vendor trees pin byte preservation with a local
    # .gitattributes; the root file covers only three src/ vendor
    # trees. Without it, the root "* text=auto eol=lf" rule can
    # rewrite line endings in these published Cargo packages.
    ga = ROOT / "research/work-items/RE-001-node115-lru-record-drop/.gitattributes"
    assert ga.is_file(), "vendor tree has no byte-preservation attributes"
    assert "vendor/** -text -filter" in ga.read_text()
