import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_recovery_urls_are_immutable_or_absent():
    manifest = json.loads((ROOT / "provenance/artifacts.json").read_text())
    for item in manifest["files"]:
        url = item.get("recovery_url")
        if url is None:
            continue
        # A recovery URL must pin the exact bytes the manifest hashes:
        # either a full commit SHA in the path or the artifact digest itself.
        assert item["sha256"] in url or any(
            len(part) == 40 and all(c in "0123456789abcdef" for c in part)
            for part in url.replace("-", "/").split("/")
        ), f"unpinned recovery_url for {item['path']}: {url}"
