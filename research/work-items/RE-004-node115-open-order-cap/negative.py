"""Rebuild source variants that do not match and print how far each method lands."""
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

SRC = (ROOT / verify.SOURCE).read_text(encoding="utf-8")
EARLY = (
    "    if count < 1000 || matches!(actor, Actor::Agent(a) if a.exempt) || user == [0xff; 20] {\n"
    "        return Ok(());\n    }\n",
    "    if count < 1000 {\n        return Ok(());\n    }\n"
    "    if let Actor::Agent(a) = actor {\n        if a.exempt {\n            return Ok(());\n        }\n    }\n"
    "    if user == [0xff; 20] {\n        return Ok(());\n    }\n",
)
UNSCOPED = (
    "    let count = {\n        let key = CountKey(user);\n"
    "        state.counts.get(&key).unwrap_or(&COUNT_DEFAULT).count\n    };\n",
    "    let count = state.counts.get(&CountKey(user)).unwrap_or(&COUNT_DEFAULT).count;\n",
)
VARIANTS = {
    "shared_borrow": [("actor: &mut Actor) -> Result", "actor: &Actor) -> Result")],
    "key_not_captured": [("    std::hint::black_box(key);\n", "")],
    "separate_early_returns": [EARLY],
    "unscoped_count_key": [UNSCOPED],
    "budget_row_at_copied": [("let (filled, cancelled) = (row.filled, row.cancelled);",
                              "let (filled, cancelled, row_at) = (row.filled, row.cancelled, row.at);"),
                             ("std::cmp::max(row.at,", "std::cmp::max(row_at,")],
    "budget_computed_last": [("    let budget = 10_000 + total / 100;\n", ""),
                             ("        budget,\n", "        budget: 10_000 + total / 100,\n")],
    "budget_differences_inline": [("    let under = cancelled.saturating_sub(filled);\n"
                                   "    let over = filled.saturating_sub(cancelled);\n", ""),
                                  ("        over,\n", "        over: filled.saturating_sub(cancelled),\n"),
                                  ("        under,\n", "        under: cancelled.saturating_sub(filled),\n")],
}


def bodies(obj):
    secs = verify.sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs}
    out = {}
    for method, *_ in verify.METHODS:
        hits = [b for n, b in data.items() if n.startswith(".text.") and method + "17h" in n]
        out[method] = hits[0] if len(hits) == 1 else None
    return out


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    secs = verify.sections(image)
    text, = [s for s in secs if s["name"] == ".text"]
    records = {r["method"]: r for r in json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]}
    for label, edits in VARIANTS.items():
        src = SRC
        for old, new in edits:
            assert src.count(old) >= 1, label
            src = src.replace(old, new)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "v.rs"
            path.write_text(src, encoding="utf-8")
            subprocess.run(["rustc", "+1.95.0", *verify.FLAGS, str(path), "-o", str(Path(temp) / "v.o")],
                           check=True)
            built = bodies((Path(temp) / "v.o").read_bytes())
        for method, start, end, *_ in verify.METHODS:
            off = text["offset"] + start - text["address"]
            target = image[off:off + end - start]
            body = built[method]
            if body is None:
                print(label, method, "no single compiled body")
            elif len(body) == len(target):
                r = compare(body, target, records[method]["relocations"])
                diff = r["non_relocation_difference_offsets"]
                print(label, method, len(body), "B, relocation_qualified", r["relocation_qualified"],
                      "non-relocation differing offsets", diff[:8], "count", len(diff))
            else:
                print(label, method, len(body), "B vs", len(target), "B target: length differs, not matched")


if __name__ == "__main__":
    main()
