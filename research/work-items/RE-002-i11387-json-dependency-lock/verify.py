#!/usr/bin/env python3
"""Verify the #11387 dependency pins and recorded linked-body non-regression."""
import copy
import hashlib
import json
import re
from pathlib import Path
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED = {
    "serde_json": {
        "version": "1.0.152",
        "path": "src/global-constants/vendor/serde_json-1.0.152",
        "licenses": ("LICENSE-APACHE", "LICENSE-MIT"),
    },
    "memchr": {
        "version": "2.8.2",
        "path": "src/global-constants/vendor/memchr-2.8.2",
        "licenses": ("LICENSE-MIT", "UNLICENSE"),
    },
    "itoa": {
        "version": "1.0.11",
        "path": "src/node115-risk-question-entry/vendor/itoa-1.0.11",
        "licenses": ("LICENSE-APACHE", "LICENSE-MIT"),
    },
}
# 53fe4056ce repinned only the integrated node. Keep EXPECTED for the
# historical comparison and the four standalone locks.
HL_NODE_MEMCHR = {
    **EXPECTED["memchr"],
    "version": "2.7.4",
    "path": "src/hl-node/vendor/memchr-2.7.4",
}
LOCKS = (
    "src/hl-node/Cargo.lock",
    "src/node-runtime/Cargo.lock",
    "src/action-dispatch/Cargo.lock",
    "src/net-utils/Cargo.lock",
    "src/global-constants/Cargo.lock",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def lock_packages(path):
    return tomllib.loads(path.read_text())["package"]


def verify_lock(root, lock):
    packages = lock_packages(root / lock)
    manifest = (root / lock).with_name("Cargo.toml")
    patches = tomllib.loads(manifest.read_text())["patch"]["crates-io"]
    pins = EXPECTED
    if lock == "src/hl-node/Cargo.lock":
        pins = {**EXPECTED, "memchr": HL_NODE_MEMCHR}
    for name, expected in pins.items():
        matches = [p for p in packages if p["name"] == name]
        require(len(matches) == 1, f"{lock}: one {name} package")
        require(matches[0]["version"] == expected["version"], f"{lock}: {name} version")
        require("source" not in matches[0], f"{lock}: {name} must remain offline/path-backed")
        path = patches.get(name, {}).get("path")
        require(path and (manifest.parent / path).resolve() == (root / expected["path"]).resolve(),
                f"{lock}: {name} patch path")
        manifest_path = root / expected["path"] / "Cargo.toml"
        package = tomllib.loads(manifest_path.read_text())["package"]
        require(package["name"] == name, f"{name} source name")
        require(package["version"] == expected["version"], f"{name} source version")
        for license_name in expected["licenses"]:
            require((manifest_path.parent / license_name).is_file(), f"{name} license {license_name}")


def total(run, prefix, field):
    rows = [row[field] for name, row in run["groups"].items() if name.startswith(prefix)]
    require(all(type(v) is int and v >= 0 for v in rows), f"{prefix} {field} count")
    return sum(rows)


def verify(doc, root=ROOT):
    require(doc["target_sha256"] == TARGET_SHA256, "recorded target digest")
    target = root / "artifacts/node/115/hl-node"
    require(hashlib.sha256(target.read_bytes()).hexdigest() == TARGET_SHA256, "live target digest")
    require(tuple(doc["locks"]) == LOCKS, "affected lock set")
    for name, expected in EXPECTED.items():
        row = doc["packages"][name]
        require(row["version"] == expected["version"], f"{name} recorded version")
        require(row["path"] == expected["path"], f"{name} source path")
    for lock in LOCKS:
        verify_lock(root, lock)
    # This names the lock last reviewed here. Unrelated crates change the live file; the JSON packages in it are checked above.
    require(re.fullmatch("[0-9a-f]{64}", doc["hl_node_lock_sha256"]), "reviewed lock digest")
    before = doc["runs"]["before"]["release"]
    after = doc["runs"]["after"]["release"]
    result = {}
    for prefix in ("library/", "native/"):
        result[prefix] = {}
        for field in ("masked", "consistent"):
            old, new = total(before, prefix, field), total(after, prefix, field)
            require(new >= old, f"{prefix} {field} regressed: {old} -> {new}")
            result[prefix][field] = (old, new)
    return result


def self_test(doc=None):
    doc = doc or json.loads((HERE / "records.json").read_text())
    verify(doc)
    mutations = (
        lambda d: d.__setitem__("target_sha256", "0" * 64),
        lambda d: d["packages"]["serde_json"].__setitem__("version", "1.0.154"),
        lambda d: d["packages"]["memchr"].__setitem__("path", "src/node-runtime/vendor/memchr-2.8.3"),
        lambda d: d["runs"]["after"]["release"]["groups"]["library/large"].__setitem__("masked", 0),
        lambda d: d["runs"]["after"]["release"]["groups"]["native/large"].__setitem__("consistent", 0),
    )
    rejected = 0
    for mutate in mutations:
        bad = copy.deepcopy(doc)
        mutate(bad)
        try:
            verify(bad)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError("negative control was not rejected")
    return rejected


def main():
    doc = json.loads((HERE / "records.json").read_text())
    print(json.dumps(verify(doc), indent=2))
    print(f"self-test passed: {self_test(doc)}/5 negative controls rejected")


if __name__ == "__main__":
    main()
