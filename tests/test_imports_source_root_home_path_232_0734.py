import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_import_manifest_publishes_no_home_directory_path():
    text = (ROOT / "provenance/imports.json").read_text()
    manifest = json.loads(text)
    # CONTRIBUTING.md: never publish home-directory state. The import
    # manifest is a provenance record, not a machine-local config.
    assert "/Users/" not in text
    assert "/home/" not in text
    assert "source_root" not in manifest
    assert manifest["files"], "imported file records must be retained"
