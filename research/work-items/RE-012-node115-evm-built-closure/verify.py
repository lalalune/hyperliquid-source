#!/usr/bin/env python3
"""Offline verifier for RE-012 evm built-gate scope closure (node #115)."""
from __future__ import annotations

import hashlib
import json
import pathlib
import re

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

REQUIRED_EVM_MODULES = (
    "src/evm/src/u256.rs",
    "src/evm/src/sha256.rs",
    "src/evm/src/db_adapter.rs",
    "src/evm/src/journal.rs",
    "src/evm/src/interpreter.rs",
    "src/evm/src/executor.rs",
    "src/evm/src/system_contracts.rs",
)

SYSTEM_CONTRACT_DIGESTS = {
    "src/evm/src/system_code/core_writer.bin": (
        544,
        "fd053fae53aa5ff797c8de9d38f5180d3c280228ae2d669ef9a83ab7834dac83",
    ),
    "src/evm/src/system_code/hype_system.bin": (
        122,
        "89c9f51d82a9ec4b4f386d157c477ac7e396bff125e461f691be57bc5d2f816a",
    ),
    "src/evm/src/system_code/whype.bin": (
        2041,
        "f7d3c155f5cbc8c04736f97f628e0547f2c7cd6d7bc38acfaf74d7e975f81d6b",
    ),
}

OWNERSHIP_READMES = (
    "src/evm/README.md",
    "src/node115-bole-reserve-reply/README.md",
    "src/node115-bole-user-reply/README.md",
    "src/node115-child-reserve-fold/README.md",
)


def verify(root: pathlib.Path, pkt: pathlib.Path) -> dict:
    summary = json.loads((pkt / "summary.json").read_text())
    if summary.get("target_sha256") != TARGET_SHA256:
        raise ValueError("target_sha256 mismatch")
    if summary.get("component") != "evm":
        raise ValueError("component mismatch")
    if summary.get("registry_deps") != 0:
        raise ValueError("non-zero registry_deps")

    comp = json.loads((root / "research/components.json").read_text())
    evm = [c for c in comp["components"] if c["id"] == "evm"][0]
    expected_paths = set(evm["implementation_paths"])
    recorded_paths = {row["path"] for row in summary["runs"]}
    missing = expected_paths - recorded_paths
    if missing:
        raise ValueError(f"evm crates missing from summary: {sorted(missing)}")

    for row in summary["runs"]:
        if row["status"] != "PASS" or row["tests"] <= 0 or row["registry_deps"] != 0:
            raise ValueError(f"invalid run record: {row}")
        cdir = root / row["path"]
        lock = cdir / "Cargo.lock"
        if not (cdir / "Cargo.toml").is_file() or not lock.is_file():
            raise ValueError(f"missing Cargo.toml/Cargo.lock for {row['path']}")
        if "registry+https" in lock.read_text():
            raise ValueError(f"crates.io registry entry in {lock}")

    if summary["crates_passed"] != summary["crates_total"]:
        raise ValueError("not all evm crates passed")

    for rel in REQUIRED_EVM_MODULES:
        p = root / rel
        if not p.is_file():
            raise ValueError(f"missing required evm module {rel}")
        src = p.read_text()
        if re.search(r"\b(todo|unimplemented)!\s*\(", src):
            raise ValueError(f"placeholder macro in {rel}")

    for rel, (expected_len, expected_sha) in SYSTEM_CONTRACT_DIGESTS.items():
        p = root / rel
        if not p.is_file():
            raise ValueError(f"missing system contract bytecode {rel}")
        data = p.read_bytes()
        if len(data) != expected_len:
            raise ValueError(f"unexpected length for {rel}: {len(data)} != {expected_len}")
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected_sha:
            raise ValueError(f"digest mismatch for {rel}: {digest} != {expected_sha}")

    for rel in OWNERSHIP_READMES:
        p = root / rel
        if not p.is_file():
            raise ValueError(f"missing ownership documentation {rel}")

    evm_readme = (root / "src/evm/README.md").read_text()
    for crate_name in (
        "node115-bole-reserve-reply",
        "node115-bole-user-reply",
        "node115-child-reserve-fold",
    ):
        if crate_name not in evm_readme:
            raise ValueError(f"src/evm/README.md missing ownership entry for {crate_name}")

    hl_lock = (root / "src/hl-node/Cargo.lock").read_text()
    if "registry+https" in hl_lock:
        raise ValueError("crates.io registry entry in src/hl-node/Cargo.lock")
    engine_rs = (root / "src/hl-node/src/engine.rs").read_text()
    for fn_name in (
        "build_small_evm_block_and_apply_l1_effects",
        "build_big_evm_block_and_apply_l1_effects",
    ):
        if f"pub fn {fn_name}" not in engine_rs:
            raise ValueError(f"missing {fn_name} in src/hl-node/src/engine.rs")
    if not (root / "src/hl-node/tests/evm_executor.rs").is_file():
        raise ValueError("missing src/hl-node/tests/evm_executor.rs")

    log_txt = (pkt / "offline-linux-check.log").read_text()
    expected_sum = (
        f"COMBINED_SUMMARY: evm_crates={summary['crates_passed']}/{summary['crates_total']} "
        f"evm_tests={summary['evm_tests_passed']} "
        f"hl_node_tests={summary['hl_node_tests_passed']} registry_deps=0"
    )
    if expected_sum not in log_txt:
        raise ValueError(f"missing expected summary in log: {expected_sum}")
    return summary


if __name__ == "__main__":
    pkt = pathlib.Path(__file__).resolve().parent
    root = pkt.parents[2]
    res = verify(root, pkt)
    print(
        f"OK: evm built closure verified ({res['crates_passed']}/{res['crates_total']} crates, "
        f"{res['evm_tests_passed']} evm tests, {res['hl_node_tests_passed']} hl-node tests, "
        f"{res['src_evm_loc']} src/evm LOC, 0 registry deps)"
    )
