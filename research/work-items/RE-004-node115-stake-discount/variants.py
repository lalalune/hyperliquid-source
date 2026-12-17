"""Replay the negative source variants for 0x3c154d0 (variants.json).

Each variant applies exact text replacements to a temporary copy of
stake_discount.rs, rebuilds with the verify.py flags and prints the body length
and the raw-equal byte count against #115. Nothing here executes target code.
"""
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify


def main():
    base = (HERE / "stake_discount.rs").read_text()
    image = (verify.ROOT / "artifacts/node/115/hl-node").read_bytes()
    text, = [s for s in verify.sections(image) if s["name"] == ".text"]
    off = text["offset"] + verify.START - text["address"]
    target = image[off:off + verify.END - verify.START]
    probe = (HERE / "probe.rs").read_text().replace("../../../", str(verify.ROOT) + "/")
    for label, edits in json.loads((HERE / "variants.json").read_text()):
        src = base
        for old, new in edits:
            verify.require(src.count(old) == 1, "variant fragment " + label)
            src = src.replace(old, new)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "stake_discount.rs").write_text(src)
            (work / "probe.rs").write_text(probe)
            saved, verify.HERE = verify.HERE, work
            try:
                body = verify.build()[0]
            finally:
                verify.HERE = saved
        eq = sum(1 for x, y in zip(body, target) if x == y)
        print("%s: %d B, raw equal %d/%d" % (label, len(body), eq, len(target)))


if __name__ == "__main__":
    main()
