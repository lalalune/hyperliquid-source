from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_bare_make_defaults_to_help_not_setup():
    text = (ROOT / "Makefile").read_text()
    assert ".DEFAULT_GOAL := help" in text
    assert "\nhelp:\n" in text
