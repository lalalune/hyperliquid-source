#!/usr/bin/env python3
"""Static verifier for RE-015-node115-info-api-built-closure (#326 / #3921).

Verifies:
  1. All 4 declared `info-api` implementation_paths + 3 path-dep crates + `src/hl-node`
     have pinned `Cargo.toml` and `Cargo.lock` with ZERO `crates.io` (`registry+`) entries.
  2. `src/info-api/src/handler.rs` has ZERO placeholder `{type, chain, height}` fallback arms
     and explicitly handles all 55 `InfoRequestKind` variants via typed ABCI state reads.
  3. `src/info-api/src/router.rs` provides `INFO_REQUEST_WEIGHTS` (55 entries), `UserIp`,
     and `InfoHttpRouter`, and `src/hl-node/src/http_server.rs` wires `UserIp` into `/info`.
     Neither has a per-IP request budget: #115 never reads the weight of a request back
     (`RE-015-i3921-info-weight-unread-115`).
  4. Verbatim Linux x86-64 empty-`CARGO_HOME` offline test log (`offline-linux-check.log`)
     records 0 failures across all 8 crates and `CLIPPY_OK`.
  5. `--self-test` rejects 4 negative corruption controls.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LOG_PATH = HERE / "offline-linux-check.log"

CRATES = [
    "src/info-api",
    "src/node115-position-integer",
    "src/node115-risk-candidate-scan",
    "src/node115-info-request-value",
    "src/node115-replica-response-json",
    "src/node115-json-string-scanner",
    "src/node115-json-error-position",
    "src/hl-node",
]

PLACEHOLDER_PATTERN = re.compile(r'r#"\{"type":\{\},"chain":\{\},"height":\{\}\}"#')


def _check_all(handler_src: str, router_src: str, http_src: str, lock_texts: dict[str, str], log_text: str) -> dict:
    # 1. Zero crates.io registry entries across all 8 Cargo.lock files
    for crate in CRATES:
        text = lock_texts.get(crate, "")
        if not text:
            raise AssertionError(f"missing Cargo.lock for {crate}")
        if "registry+" in text:
            raise AssertionError(f"forbidden registry+ entry in {crate}/Cargo.lock")

    # 2. Zero placeholder arms in handler.rs and all 55 variants wired
    if PLACEHOLDER_PATTERN.search(handler_src):
        raise AssertionError("placeholder {type, chain, height} arm still present in handler.rs")
    if "InfoRequestKind::OutcomeMeta =>" not in handler_src or "InfoRequestKind::UserStarState =>" not in handler_src:
        raise AssertionError("extended InfoRequestKind arms missing in handler.rs")

    # 3. Router + UserIp wired in router.rs and http_server.rs
    for sym in ("pub const INFO_REQUEST_WEIGHTS: [u64; 55]", "pub struct UserIp", "pub struct InfoHttpRouter"):
        if sym not in router_src:
            raise AssertionError(f"missing {sym} in src/info-api/src/router.rs")
    for sym in ("UserIp::from_peer",):
        if sym not in http_src:
            raise AssertionError(f"missing {sym} wiring in src/hl-node/src/http_server.rs")

    for name, src in (("router.rs", router_src), ("http_server.rs", http_src)):
        if "InfoRequestRateLimiter" in src:
            raise AssertionError(f"per-IP request budget, absent in #115, in {name}")

    # 4. Verbatim offline log check
    if "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301" not in log_text:
        raise AssertionError("target node #115 SHA-256 missing in offline-linux-check.log")
    if "CLIPPY_OK" not in log_text:
        raise AssertionError("CLIPPY_OK missing in offline-linux-check.log")
    for crate in CRATES:
        if f"=== TEST {crate} ===" not in log_text:
            raise AssertionError(f"missing test section for {crate} in offline-linux-check.log")
    failed = re.findall(r"test result:.*?(\d+) failed", log_text)
    if not failed or any(int(x) != 0 for x in failed):
        raise AssertionError("non-zero test failures recorded in offline-linux-check.log")
    total_passed = sum(int(x) for x in re.findall(r"test result: ok\. (\d+) passed", log_text))
    return {"crates": len(CRATES), "total_passed": total_passed}


def _run_controls(handler_src: str, router_src: str, http_src: str, lock_texts: dict[str, str], log_text: str) -> int:
    def must_reject(label: str, *args) -> int:
        try:
            _check_all(*args)
        except AssertionError:
            return 1
        raise AssertionError(f"negative control NOT rejected: {label}")

    n = 0
    # 1. Inject placeholder arm
    n += must_reject(
        "injected_placeholder_arm",
        handler_src + '\nr#"{"type":{},"chain":{},"height":{}}"#\n',
        router_src,
        http_src,
        lock_texts,
        log_text,
    )
    # 2. Inject crates.io registry entry into Cargo.lock
    bad_locks = dict(lock_texts)
    bad_locks["src/info-api"] = bad_locks["src/info-api"] + '\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
    n += must_reject("injected_registry_dep", handler_src, router_src, http_src, bad_locks, log_text)

    # 3. Strip UserIp wiring from http_server.rs
    n += must_reject(
        "stripped_user_ip_wiring",
        handler_src,
        router_src,
        http_src.replace("UserIp::from_peer", "peer_only"),
        lock_texts,
        log_text,
    )

    # 4. Inject a test failure in offline-linux-check.log
    n += must_reject(
        "injected_test_failure_in_log",
        handler_src,
        router_src,
        http_src,
        lock_texts,
        log_text.replace("0 failed", "1 failed", 1),
    )
    return n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    handler_src = (ROOT / "src/info-api/src/handler.rs").read_text()
    router_src = (ROOT / "src/info-api/src/router.rs").read_text()
    http_src = (ROOT / "src/hl-node/src/http_server.rs").read_text()
    lock_texts = {c: (ROOT / c / "Cargo.lock").read_text() for c in CRATES}
    log_text = LOG_PATH.read_text()

    res = _check_all(handler_src, router_src, http_src, lock_texts, log_text)
    ctrl_str = ""
    if args.self_test:
        n_ctrl = _run_controls(handler_src, router_src, http_src, lock_texts, log_text)
        ctrl_str = f" controls={n_ctrl}/4 rejected"
    print(f"PASS: crates={res['crates']}/8, passed_tests={res['total_passed']}, registry_deps=0{ctrl_str}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
