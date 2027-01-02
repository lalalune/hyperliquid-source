#!/usr/bin/env python3
"""Offline verifier for RE-005 serialization built-gate scope closure (node #115)."""
from __future__ import annotations
import json, pathlib, re

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STUB_RE = re.compile(r"\b(todo!|unimplemented!|OtherVariant)\b")

def verify(root: pathlib.Path, pkt: pathlib.Path) -> dict:
    summary = json.loads((pkt / "summary.json").read_text())
    if summary.get("target_sha256") != TARGET_SHA256:
        raise ValueError("target_sha256 mismatch")
    if summary.get("component") != "serialization":
        raise ValueError("component mismatch")
    if summary.get("registry_deps") != 0:
        raise ValueError(f"non-zero registry_deps: {summary.get('registry_deps')}")
    if summary.get("bincode_fork_stub_hits") != 0:
        raise ValueError("non-zero stub hits in summary")
    comp = json.loads((root / "research/components.json").read_text())
    ser = [c for c in comp["components"] if c["id"] == "serialization"][0]
    expected_paths = set(ser["implementation_paths"])
    recorded_paths = {row["path"] for row in summary["crates"]}
    extra = recorded_paths - expected_paths
    if extra:
        raise ValueError(f"crates beyond closure summary: {sorted(extra)}")
    missing = expected_paths - recorded_paths
    if missing:
        raise ValueError(f"crates missing from closure summary: {sorted(missing)}")
    for row in summary["crates"]:
        if row["status"] != "PASS" or row["tests"] <= 0 or row["registry_deps"] != 0:
            raise ValueError(f"failing or zero-test crate record: {row}")
        cdir = root / row["path"]
        lock = cdir / "Cargo.lock"
        if not (cdir / "Cargo.toml").is_file() or not lock.is_file():
            raise ValueError(f"missing Cargo.toml or Cargo.lock for {row['path']}")
        if "registry+https" in lock.read_text():
            raise ValueError(f"crates.io registry entry found in {lock}")
    bf_src = sorted((root / "src/bincode-fork/src").glob("*.rs"))
    if not bf_src:
        raise ValueError("missing src/bincode-fork/src/*.rs")
    for p in bf_src:
        if STUB_RE.search(p.read_text()):
            raise ValueError(f"stub placeholder found in {p}")
    hl_toml = (root / "src/hl-node/Cargo.toml").read_text()
    if 'bincode-fork = { path = "../bincode-fork" }' not in hl_toml:
        raise ValueError("bincode-fork not linked in src/hl-node/Cargo.toml")
    log_txt = (pkt / "offline-linux-check.log").read_text()
    expected_sum = f"SUMMARY: passed={summary['crates_passed']}/{summary['crates_total']} failed=0 total_tests={summary['total_tests_passed']} registry_deps=0"
    if expected_sum not in log_txt:
        raise ValueError(f"offline-linux-check.log missing expected summary: {expected_sum}")
    return summary

if __name__ == "__main__":
    pkt = pathlib.Path(__file__).resolve().parent
    root = pkt.parents[2]
    res = verify(root, pkt)
    print(f"OK: serialization built closure verified ({res['crates_passed']}/{res['crates_total']} crates, {res['total_tests_passed']} tests, 0 registry deps)")
