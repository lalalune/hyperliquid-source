"""Rebuild source variants that do not match 0x2a82220 and print how far each lands."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
import verify
from byte_progress import compare

SRC = (ROOT / verify.SOURCE).read_text()
EARLY = (
    "    if count < 1000 || matches!(actor, Actor::Agent(a) if a.exempt) || user == [0xff; 20] {\n"
    "        return Ok(());\n    }\n",
    "    if count < 1000 {\n        return Ok(());\n    }\n"
    "    if let Actor::Agent(a) = actor {\n        if a.exempt {\n            return Ok(());\n        }\n    }\n"
    "    if user == [0xff; 20] {\n        return Ok(());\n    }\n",
)
VARIANTS = {
    "shared_borrow": [("actor: &mut Actor) -> Result", "actor: &Actor) -> Result")],
    "key_not_captured": [("    std::hint::black_box(key);\n", "")],
    "separate_early_returns": [EARLY],
}


def body_of(obj):
    syms = {}
    secs = verify.sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs}
    for name, body in data.items():
        if name.startswith(".text.") and verify.METHOD + "17h" in name:
            return body
    raise ValueError("no body")


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    secs = verify.sections(image)
    text, = [s for s in secs if s["name"] == ".text"]
    off = text["offset"] + verify.START - text["address"]
    target = image[off:off + verify.END - verify.START]
    fields = json.loads((HERE / "records.json").read_text())["records"][0]["relocations"]
    for label, edits in VARIANTS.items():
        src = SRC
        for old, new in edits:
            assert src.count(old) == 1, label
            src = src.replace(old, new)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "v.rs"
            path.write_text(src)
            subprocess.run(["rustc", "+1.95.0", *verify.FLAGS, str(path), "-o", str(Path(temp) / "v.o")],
                           check=True)
            body = body_of((Path(temp) / "v.o").read_bytes())
        if len(body) == len(target):
            r = compare(body, target, fields)
            diff = r["non_relocation_difference_offsets"]
            print(label, len(body), "B, relocation_qualified", r["relocation_qualified"],
                  "non-relocation differing offsets", diff[:8], "count", len(diff))
        else:
            print(label, len(body), "B vs", len(target), "B target: length differs, not matched")


if __name__ == "__main__":
    main()
