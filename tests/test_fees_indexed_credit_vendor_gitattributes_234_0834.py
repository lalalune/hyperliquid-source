from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_fees_indexed_credit_vendor_gitattributes():
    # Sibling vendor trees pin byte preservation with a local
    # .gitattributes; the root file covers only three src/ vendor
    # trees. Without it, the root "* text=auto eol=lf" rule can
    # rewrite line endings in these published Cargo packages.
    ga = ROOT / "src/node115-fees/indexed-credit/.gitattributes"
    assert ga.is_file(), "vendor tree has no byte-preservation attributes"
    assert "vendor/** -text -filter" in ga.read_text()
