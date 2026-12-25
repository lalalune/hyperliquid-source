#!/usr/bin/env python3
"""Offline verification and negative-control suite for RE-012-i3929-hl-node-apis-and-operations (RR-10, node #115)."""
import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REQUIRED_BINS = ['http_load', 'ops_resilience', 'evm_rpc_synchronized_ops_w2', 'offline_server_and_state_api', 'orderbook_and_spot_api', 'info_request', 'info_state', 'http_info_endpoints', 'wired_info_routes', 'core_info_replies', 'exchange_status_checkpoint', 's7_bridge_evm_rpc_integration', 'evm_executor', 'evm_blocks_and_rpc', 'evm_call_and_estimate_gas', 'evm_request_limits', 'evm_rpc_malformed_json', 'evm_rpc_batch_duplicate_keys', 'evm_restart', 'ledger_restart', 'market_restart', 'bridge_restart', 'dry_run_data_dir_readonly', 'nonvalidator_startup', 'validator_node_config', 'visor_state_file', 'state_file_cli_115']
REQUIRED_CAPS = ['health_info_and_evm_apis_from_synchronized_state', 'persistence_across_restarts', 'http_connection_cap_503_and_body_limit_413', 'observable_failure_controls']


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / TARGET_REL).is_file() and (p / "src/hl-node/Cargo.toml").is_file():
            return p
    raise SystemExit("Could not locate repository root")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def validate(doc: dict, log_text: str, lock_text: str, live_target_sha: str, root: Path) -> list[str]:
    errs = []
    if doc.get("target_sha256") != TARGET_SHA256 or live_target_sha != TARGET_SHA256:
        errs.append("target_sha256 mismatch")
    if "registry+" in lock_text or "git+" in lock_text:
        errs.append("src/hl-node/Cargo.lock contains external source")
    if not doc.get("offline_empty_cargo_home") or doc.get("remote_sources") != 0:
        errs.append("offline empty CARGO_HOME containment violated")
    if doc.get("tests_failed") != 0 or doc.get("tests_ignored") != 0 or doc.get("tests_passed", 0) <= 0:
        errs.append("test totals not clean")
    if "\r" in log_text:
        errs.append("acceptance.log must use LF line endings")
    suites = doc.get("suites", {})
    total = 0
    for b in REQUIRED_BINS:
        if not (root / "src/hl-node/tests" / f"{b}.rs").is_file():
            errs.append(f"missing test source file src/hl-node/tests/{b}.rs")
        s = suites.get(b)
        if not s or s.get("result") != "ok" or s.get("failed", 1) != 0 or s.get("passed", 0) <= 0:
            errs.append(f"suite failed or missing: {b}")
        else:
            total += s["passed"]
        if f"SUITE {b}: result=ok" not in log_text:
            errs.append(f"acceptance.log missing suite pass line for {b}")
    if total != doc.get("tests_passed"):
        errs.append(f"tests_passed mismatch: sum={total} vs recorded={doc.get('tests_passed')}")
    caps = doc.get("required_capabilities", {})
    for k in REQUIRED_CAPS:
        if not caps.get(k):
            errs.append(f"required capability not verified: {k}")
    nc = doc.get("honest_non_claims", {})
    if nc.get("public_mainnet_testnet_p2p_sync") is not False or nc.get("whole_elf_equivalence") is not False:
        errs.append("honest_non_claims must remain false")
    return errs


def run_self_test(doc: dict, log_text: str, lock_text: str, live_target_sha: str, root: Path):
    cases = []
    d1 = copy.deepcopy(doc); d1["target_sha256"] = "0" * 64
    e1 = validate(d1, log_text, lock_text, live_target_sha, root)
    cases.append(("corrupt_target_sha256", bool(e1), "; ".join(e1)))
    e2 = validate(doc, log_text, lock_text + '\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n', live_target_sha, root)
    cases.append(("external_registry_lock", bool(e2), "; ".join(e2)))
    d3 = copy.deepcopy(doc); del d3["suites"][REQUIRED_BINS[0]]
    e3 = validate(d3, log_text, lock_text, live_target_sha, root)
    cases.append(("missing_required_suite", bool(e3), "; ".join(e3)))
    d4 = copy.deepcopy(doc); d4["suites"][REQUIRED_BINS[0]]["failed"] = 1
    e4 = validate(d4, log_text, lock_text, live_target_sha, root)
    cases.append(("suite_test_failure", bool(e4), "; ".join(e4)))
    d5 = copy.deepcopy(doc); d5["required_capabilities"][REQUIRED_CAPS[0]] = False
    e5 = validate(d5, log_text, lock_text, live_target_sha, root)
    cases.append(("missing_required_capability", bool(e5), "; ".join(e5)))
    d6 = copy.deepcopy(doc); d6["honest_non_claims"]["public_mainnet_testnet_p2p_sync"] = True
    e6 = validate(d6, log_text, lock_text, live_target_sha, root)
    cases.append(("inflated_non_claim", bool(e6), "; ".join(e6)))
    return cases


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    root = find_repo_root(HERE)
    live_sha = sha256_file(root / TARGET_REL)
    lock_text = (root / "src/hl-node/Cargo.lock").read_text()
    doc = json.loads((HERE / "acceptance.json").read_text())
    log_text = (HERE / "acceptance.log").read_text()
    errs = validate(doc, log_text, lock_text, live_sha, root)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print(f"PASS: RR-10 (APIs and operations) verified (target={TARGET_SHA256[:12]}..., suites={doc['suite_count']}, tests_passed={doc['tests_passed']}, failed=0, remote=0)")
    if args.self_test:
        cases = run_self_test(doc, log_text, lock_text, live_sha, root)
        for name, ok, msg in cases:
            print(f"  SELF-TEST {name}: {'REJECTED (ok)' if ok else 'MISSED (FAIL)'} -> {msg}")
        if any(not ok for _, ok, _ in cases):
            return 1
        print(f"SELF-TEST PASS: {len(cases)}/{len(cases)} negative corruption controls rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
