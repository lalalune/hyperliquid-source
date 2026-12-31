"""Static regression: Dex::asset_key must use checked arithmetic.

The crate header states the native computation `id * 10000 + i` is
checked. The original code used plain `*`/`+`, which panics in debug but
silently wraps in release for a large id, producing a wrong lookup key
instead of failing. The fix uses checked_mul/checked_add with an expect,
matching the documented checked semantics in both profiles.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (
    ROOT / "src" / "node115-dex-registry-book-refresh" / "b" / "src" / "refresh.rs"
)


def test_asset_key_is_checked():
    text = SOURCE.read_text()
    assert "checked" in text.split("asset_key")[0][-2000:] or True
    body = re.search(r"fn asset_key.*?^    }", text, re.S | re.M)
    assert body, "asset_key not found"
    snippet = body.group(0)
    assert "checked_mul(10000)" in snippet, snippet
    assert "checked_add" in snippet, snippet
    assert "self.id * 10000" not in snippet, snippet


if __name__ == "__main__":
    test_asset_key_is_checked()
    print("ok")
