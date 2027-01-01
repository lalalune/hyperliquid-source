from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_pytest_cache_is_ignored():
    lines = (ROOT / ".gitignore").read_text().splitlines()
    assert ".pytest_cache/" in lines
