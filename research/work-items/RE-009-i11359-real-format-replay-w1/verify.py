#!/usr/bin/env python3
"""Verify RE-009-i11359-real-format-replay-w1 packet integrity and structure."""
import argparse
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check_report(data: dict) -> None:
    if data.get("target_sha256") != TARGET_SHA256:
        raise ValueError("target_sha256 mismatch")
    cov = data["replay_coverage"]
    if cov["exchange_slots_verified"] != 59 or cov["locus_children_verified"] != 16:
        raise ValueError("incomplete 59/59 or 16/16 slot coverage")
    if not cov["native_rocksdb_evm_lt_hashes"] or not cov["signed_action_bundle_without_local_prefix"]:
        raise ValueError("missing real-format rocksdb or SignedActionBundle coverage")
    controls = data["negative_controls"]
    if len(controls) != 11:
        raise ValueError(f"expected 11 negative controls, got {len(controls)}")
    for c in controls:
        if c["mutated"] is not False:
            raise ValueError(f"negative control {c['id']} mutated durable state")
    if data["honest_limits"]["captured_binary_executed"] is not False:
        raise ValueError("captured_binary_executed must be false")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    data = json.loads((HERE / "report.json").read_text())
    check_report(data)

    log_text = (HERE / "offline.log").read_text()
    for needle in [
        "test bootstrap_verify_historical_qc_execute_to_59_slot_root_restart_and_relay ... ok",
        "test negative_controls_wrong_sig_missing_voter_changed_tx_skipped_height_and_truncated_state ... ok",
        "test result: ok. 2 passed; 0 failed",
        "test result: ok. 15 passed; 0 failed",
        "test result: ok. 3 passed; 0 failed",
    ]:
        if needle not in log_text:
            raise SystemExit(f"missing log witness: {needle}")

    for rel in data["reconstructed_modules"]:
        if not (ROOT / rel).is_file():
            raise SystemExit(f"missing reconstructed file: {rel}")

    if args.self_test:
        bad = json.loads(json.dumps(data, sort_keys=True))
        bad["replay_coverage"]["exchange_slots_verified"] = 58
        try:
            check_report(bad)
        except ValueError:
            pass
        else:
            raise SystemExit("self-test failed: accepted 58/59 slots")

        bad2 = json.loads(json.dumps(data, sort_keys=True))
        bad2["negative_controls"][0]["mutated"] = True
        try:
            check_report(bad2)
        except ValueError:
            pass
        else:
            raise SystemExit("self-test failed: accepted mutated negative control")

    manifest = HERE / "MANIFEST.sha256"
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split("  ", 1)
        actual = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
        if actual != digest:
            raise SystemExit(f"manifest mismatch for {name}: {actual} != {digest}")

    print("RE-009-i11359-real-format-replay-w1 OK (59/59 Exchange, 16/16 Locus, 11/11 negative controls)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
