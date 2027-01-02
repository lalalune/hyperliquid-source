#!/usr/bin/env python3
"""names.py OUT: copy the probe RE-002-node115-deps-wave-operations to OUT and give its enums the names of #115.

The renaming of VoteGlobalAction and of the types of outcome.rs, and serde_json 1.0.152 in place of 1.0.157, are those of names.py and names.tsv of
RE-010-i3912-action-wire-named-variants-relocations-final. This file adds the two enums of perp.rs in STAR. Only names change; the wire names stay.
"""
import importlib.util
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
ITEMS = ROOT / "research/work-items"
STAR = {"StarOperation": "Hip3StarOperation", "StarAction": "Hip3StarProxyOperation"}
spec = importlib.util.spec_from_file_location("named_variants", ITEMS / "RE-010-i3912-action-wire-named-variants-relocations-final/names.py")
earlier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(earlier)


def swap(text, names):
    for was, name in names.items():
        text = re.sub(r"\b%s\b" % was, name, text)
    return text


def source(name, text):
    """One source file of the probe with the names of #115."""
    text = earlier.renamed(text) if name == "vote.rs" else re.sub(r"\bvote::DeployerChange\b", "vote::ValidatorL1VoteAction", text)
    return swap(text, {**earlier.TYPES, **STAR})


def main(out):
    shutil.copytree(ITEMS / "RE-002-node115-deps-wave-operations", out, ignore=shutil.ignore_patterns("*.bin", "census*", "*.md", "*.log", "MANIFEST*"))
    for path in sorted(out.glob("src/*.rs")):
        path.write_text(source(path.name, path.read_text()))
    for path in (out / "Cargo.toml", out / "Cargo.lock"):  # the probe takes 1.0.157, which #115 contradicts
        text = path.read_text()
        new = text.replace("src/node115-db/vendor/serde_json-1.0.157", "src/global-constants/vendor/serde_json-1.0.152").replace("1.0.157", "1.0.152")
        assert text != new and new.count("1.0.152") == (1 if path.suffix == ".lock" else 2)
        path.write_text(new.replace('"../../../src/', '"%s/src/' % ROOT))
    manifest = out / "jem/Cargo.toml"  # its source is in a neighbouring packet
    manifest.write_text(manifest.read_text().replace('"../../RE-', '"%s/RE-' % ITEMS))


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
