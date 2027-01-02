"""Reject plausible wrong readers and corrupt compiler evidence without touching inputs."""
from copy import deepcopy
from pathlib import Path
import shutil
import tempfile

import verify as v

MAIN, LIB = Path("src/main.rs"), Path("sampler/src/lib.rs")
# Each row: name, file, replacements, functions that must stop matching, functions that must still match.
SOURCES = [
    ("results returned by value", MAIN, [
        ("pub fn balance(out: &mut U256, c: Capture<\u0027_>) {", "pub fn balance(c: Capture<\u0027_>) -> U256 {"),
        ("pub fn storage(out: &mut B256, c: StorageCapture<\u0027_>) {", "pub fn storage(c: StorageCapture<\u0027_>) -> B256 {"),
        ("*out = timed_read(lock, &site, |g| {\n        account", "return timed_read(lock, &site, |g| {\n        account"),
        ("*out = timed_read(lock, &site, |g| {\n        // The", "return timed_read(lock, &site, |g| {\n        // The"),
        ("fn(&mut U256, Capture)", "fn(Capture) -> U256"),
        ("fn(&mut B256, StorageCapture)", "fn(StorageCapture) -> B256"),
    ], ["balance", "storage"], ["transaction_count"]),
    ("overlap helper inlined before ThinLTO", LIB, [
        ("pub fn overlap_of", "#[inline(always)]\npub fn overlap_of"),
    ], ["storage"], ["balance", "transaction_count"]),
    ("lookup error matched without being bound", MAIN, [
        ("        Err(e) => {\n            drop(e);\n            None\n        }\n    }\n}\n#[inline(never)]",
         "        Err(_) => None,\n    }\n}\n#[inline(never)]"),
    ], ["balance"], ["storage", "transaction_count"]),
    ("little-endian slot value", MAIN, [
        ("B256::new(value.to_be_bytes())", "B256::new(value.to_le_bytes())"),
    ], ["storage"], ["balance", "transaction_count"]),
]


def rejected(name, source, image):
    try:
        v.validate(name, source, image)
    except ValueError as exc:
        return str(exc)
    return None


def main():
    image = v.target()
    with tempfile.TemporaryDirectory() as td:
        for label, file, edits, broken, intact in SOURCES:
            harness = Path(td) / "harness"
            shutil.rmtree(harness, ignore_errors=True)
            # shutil.copy gives fresh timestamps, so Cargo rebuilds a file restored from an earlier edit.
            shutil.copytree(v.HERE / "harness", harness, copy_function=shutil.copy)
            text = (harness / file).read_text()
            changed = 0
            for old, new in edits:
                changed += text.count(old)
                text = text.replace(old, new)
            v.check(changed, f"no edit for {label}")
            (harness / file).write_text(text)
            for old in sorted(Path(td, "target").glob("release/deps/rpc_read-*")):
                old.unlink()
            built = v.build(harness, Path(td) / "target")
            for name in broken:
                reason = rejected(name, built[name], image)
                v.check(reason, f"accepted {name}: {label}")
                size = v.READS[name][1] - v.READS[name][0]
                print(f"{name}: {label}: {len(built[name][0])} B vs {size}, rejected ({reason})")
            for name in intact:
                v.check(rejected(name, built[name], image) is None, f"{name} changed: {label}")
    records = v.json.loads((v.HERE / "records.json").read_text())
    blob, offset = (v.HERE / "bodies.bin").read_bytes(), 0
    for row in records["windows"]:
        name, size, meta = row["name"], row["end"] - row["start"], row["compiler"]
        body = blob[offset:offset+size]
        offset += size
        v.check(rejected(name, (body, meta), image) is None, "committed evidence")
        for label in ("opcode", "field", "bijection", "pool", "once.rs", "LSDA"):
            data, test = deepcopy(meta), body
            if label == "opcode":
                test = bytes([body[0] ^ 1]) + body[1:]
            elif label == "field":
                data["fields"].pop(0)
            elif label == "bijection":
                data["fields"][2]["symbol"] = "split_clock"
            elif label == "pool":
                next(o for o in data["objects"].values() if "pool" in o)["pool"] = "00"
            elif label == "once.rs":
                next(o for o in data["objects"].values() if "path" in o)["path"] += "x"
            else:
                data["lsda"] = "00" + data["lsda"][2:]
            reason = rejected(name, (test, data), image)
            v.check(reason, f"accepted {name} {label}")
            print(f"{name}: corrupt {label}: rejected ({reason})")


if __name__ == "__main__":
    main()
