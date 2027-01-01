"""Regression: census.py must pin UTF-8 on text I/O (locale-independent)."""
import ast, pathlib
TOOL = pathlib.Path(__file__).resolve().parents[1] / "research/work-items/RE-001-reversed-sum-threshold-532e0-115/census.py"
def _sites():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("read_text", "write_text")]
def test_text_io_sites_exist():
    assert _sites(), "expected at least one read_text/write_text site"
def test_every_text_io_site_pins_utf8():
    for n in _sites():
        kw = {k.arg: k.value for k in n.keywords}
        assert "encoding" in kw, f"line {n.lineno}: {n.func.attr} without encoding"
        assert isinstance(kw["encoding"], ast.Constant) and kw["encoding"].value == "utf-8"
def test_utf8_roundtrip():
    s = "census-\u2713-\u00e9"
    assert s.encode("utf-8").decode("utf-8") == s
