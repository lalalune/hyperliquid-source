#!/usr/bin/env python3
"""Verify RE-012-i11361-evm-ops-w2 evidence packet against node #115 and hl-node sources."""
import argparse
import copy
import json
import re
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BACKLOG_FILE_OFFSET = 0x5CA38CF
BACKLOG_BYTES = bytes.fromhex("be80000000")


def extract_router_methods(router_text: str) -> list[str]:
    m_main = re.search(
        r"pub\s+const\s+EVM_RPC_CORE_METHODS\s*:\s*\[&str;\s*26\]\s*=\s*\[(.*?)\];",
        router_text,
        re.S,
    )
    m_extra = re.search(
        r"pub\s+const\s+EVM_RPC_EXTRA_METHODS\s*:\s*\[&str;\s*2\]\s*=\s*\[(.*?)\];",
        router_text,
        re.S,
    )
    m_write = re.search(
        r'pub\s+const\s+EVM_RPC_WRITE_FORWARD_METHOD\s*:\s*&str\s*=\s*"([^"]+)";',
        router_text,
    )
    if not (m_main and m_extra and m_write):
        raise ValueError("failed to parse method constants from src/evm-rpc/src/method_router.rs")
    methods = re.findall(r'"([^"]+)"', m_main.group(1))
    methods += re.findall(r'"([^"]+)"', m_extra.group(1))
    methods.append(m_write.group(1))
    return methods


def extract_max_connections(http_server_text: str) -> int:
    m = re.search(r"pub\s+const\s+MAX_CONNECTIONS\s*:\s*usize\s*=\s*(\d+)\s*;", http_server_text)
    if not m:
        raise ValueError("MAX_CONNECTIONS constant not found in src/hl-node/src/http_server.rs")
    return int(m.group(1))


def parse_telemetry_from_log(log_text: str) -> list[dict[str, int]]:
    rows = []
    pat = re.compile(
        r"^SYNC_TELEMETRY\s+height=(\d+)\s+vm_rss_kib=(\d+)\s+vm_hwm_kib=(\d+)\s+disk_bytes=(\d+)\s*$",
        re.M,
    )
    for m in pat.finditer(log_text):
        rows.append(
            {
                "height": int(m.group(1)),
                "vm_rss_kib": int(m.group(2)),
                "vm_hwm_kib": int(m.group(3)),
                "disk_bytes": int(m.group(4)),
            }
        )
    return rows


def check_report(
    report: dict,
    *,
    router_methods: list[str],
    max_connections: int,
    backlog_bytes: bytes | None,
    log_text: str,
    artifacts_json_text: str,
    cargo_lock_text: str,
) -> None:
    if report.get("target_sha256") != TARGET_SHA256:
        raise ValueError(f"target_sha256 mismatch: {report.get('target_sha256')}")
    if TARGET_SHA256 not in artifacts_json_text:
        raise ValueError("provenance/artifacts.json does not contain target_sha256")

    evm = report.get("evm_rpc_methods", {})
    methods = evm.get("methods", [])
    if evm.get("total") != 29 or len(methods) != 29:
        raise ValueError(f"expected 29 EVM methods, got total={evm.get('total')} len={len(methods)}")
    if len(set(methods)) != 29:
        raise ValueError("duplicate method in evm_rpc_methods.methods")
    if methods != router_methods:
        raise ValueError("report evm_rpc_methods.methods diverges from src/evm-rpc/src/method_router.rs")
    if evm.get("synchronized_restart_verification", {}).get("methods_verified") != 29:
        raise ValueError("synchronized_restart_verification.methods_verified must be 29")

    conn = report.get("connection_limits_115", {}).get("http_listener", {})
    if conn.get("backlog_value") != 128 or conn.get("hl_node_const_value") != 128:
        raise ValueError("connection limit backlog/const must be 128")
    if conn.get("backlog_instruction_bytes_hex") != BACKLOG_BYTES.hex():
        raise ValueError("backlog_instruction_bytes_hex mismatch")
    if max_connections != 128:
        raise ValueError(f"hl-node MAX_CONNECTIONS expected 128, got {max_connections}")
    if backlog_bytes is not None and backlog_bytes != BACKLOG_BYTES:
        raise ValueError(
            f"binary bytes at 0x{BACKLOG_FILE_OFFSET:x} expected {BACKLOG_BYTES.hex()}, got {backlog_bytes.hex()}"
        )

    samples = report.get("synchronized_telemetry_120_blocks", {}).get("samples", [])
    log_samples = parse_telemetry_from_log(log_text)
    if len(samples) != 6 or samples != log_samples:
        raise ValueError(f"telemetry samples mismatch: report={samples} log={log_samples}")
    if samples[0]["height"] != 0 or samples[-1]["height"] != 120:
        raise ValueError("telemetry heights must span 0..120")
    rss_delta = samples[-1]["vm_rss_kib"] - samples[0]["vm_rss_kib"]
    disk_delta = samples[-1]["disk_bytes"] - samples[0]["disk_bytes"]
    if report["synchronized_telemetry_120_blocks"].get("rss_delta_kib") != rss_delta:
        raise ValueError("rss_delta_kib mismatch")
    if report["synchronized_telemetry_120_blocks"].get("disk_delta_bytes") != disk_delta:
        raise ValueError("disk_delta_bytes mismatch")

    required_log_markers = [
        "OK: 153 emulated #115 evm-rpc vectors match across 18 FDEs / 6 subsystems, controls=8/8 rejected",
        "rejected mutation 2",
        "sibling static checks: 56 passed (4 negative controls rejected)",
        "all 1001 accepted spans matched with permit pending when polled",
        "Running tests/evm_rpc_synchronized_ops_w2.rs",
        "Running tests/ops_resilience.rs",
    ]
    for marker in required_log_markers:
        if marker not in log_text:
            raise ValueError(f"offline.log missing required verification marker: {marker}")

    suites = report.get("rust_test_suites_verified", {})
    if suites.get("evm_rpc_total_failed") != 0 or suites.get("hl_node_total_failed") != 0:
        raise ValueError("nonzero failed test count recorded")
    sum_hl = sum(s["passed"] for s in suites.get("hl_node_suites", []))
    if sum_hl != suites.get("hl_node_total_passed") or sum_hl < 292:
        raise ValueError(f"hl_node_total_passed mismatch: sum={sum_hl} recorded={suites.get('hl_node_total_passed')}")

    if 'name = "hl-node"' not in cargo_lock_text or 'name = "evm-rpc"' not in cargo_lock_text:
        raise ValueError("src/hl-node/Cargo.lock missing expected workspace packages")

    non_claims = report.get("non_claims", {})
    for key in (
        "public_mainnet_testnet_p2p_sync",
        "public_raw_tx_forwarding",
        "whole_elf_equivalence",
        "info_api_55_request_closure",
    ):
        if non_claims.get(key) is not False:
            raise ValueError(f"non_claims.{key} must be explicitly False")


def read_target_backlog_bytes(binary_path: Path) -> bytes | None:
    if not binary_path.is_file():
        return None
    size = binary_path.stat().st_size
    if size < BACKLOG_FILE_OFFSET + len(BACKLOG_BYTES):
        return None
    with binary_path.open("rb") as f:
        header = f.read(4)
        if header != b"\x7fELF":
            return None
        f.seek(BACKLOG_FILE_OFFSET)
        return f.read(len(BACKLOG_BYTES))


def run_self_test(
    report: dict,
    *,
    router_methods: list[str],
    max_connections: int,
    backlog_bytes: bytes | None,
    log_text: str,
    artifacts_json_text: str,
    cargo_lock_text: str,
) -> int:
    def must_fail(name: str, mut_report=None, **overrides) -> None:
        r = copy.deepcopy(report) if mut_report is None else mut_report
        kw = dict(
            router_methods=list(router_methods),
            max_connections=max_connections,
            backlog_bytes=backlog_bytes if backlog_bytes is not None else BACKLOG_BYTES,
            log_text=log_text,
            artifacts_json_text=artifacts_json_text,
            cargo_lock_text=cargo_lock_text,
        )
        kw.update(overrides)
        try:
            check_report(r, **kw)
        except ValueError:
            return
        raise AssertionError(f"corruption control '{name}' unexpectedly passed")

    # 1. Mutated target SHA-256
    r1 = copy.deepcopy(report)
    r1["target_sha256"] = "0" * 64
    must_fail("wrong_target_sha256", r1)

    # 2. Missing EVM method (28/29)
    r2 = copy.deepcopy(report)
    r2["evm_rpc_methods"]["methods"] = r2["evm_rpc_methods"]["methods"][:-1]
    r2["evm_rpc_methods"]["total"] = 28
    must_fail("missing_evm_method", r2)

    # 3. Divergent method name vs method_router.rs
    r3 = copy.deepcopy(report)
    r3["evm_rpc_methods"]["methods"][0] = "eth_fabricatedMethod"
    must_fail("method_router_divergence", r3)

    # 4. Wrong MAX_CONNECTIONS (64 vs 128)
    must_fail("stale_max_connections_64", max_connections=64)

    # 5. Mutated #115 binary instruction bytes at 0x5ca38cf (0x40 instead of 0x80)
    must_fail("wrong_backlog_instruction_bytes", backlog_bytes=bytes.fromhex("be40000000"))

    # 6. Tampered telemetry sample vs offline.log
    r6 = copy.deepcopy(report)
    r6["synchronized_telemetry_120_blocks"]["samples"][-1]["vm_rss_kib"] += 1
    must_fail("tampered_telemetry_sample", r6)

    # 7. Missing emulation marker in offline.log
    must_fail("missing_emulation_log_marker", log_text=log_text.replace("controls=8/8 rejected", "controls=0/8"))

    # 8. Dishonest non-claim flip
    r8 = copy.deepcopy(report)
    r8["non_claims"]["whole_elf_equivalence"] = True
    must_fail("dishonest_non_claim_flip", r8)

    return 8


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run 8 negative corruption controls")
    args = parser.parse_args()

    report = json.loads((PACKET_DIR / "report.json").read_text(encoding="utf-8"))
    log_text = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
    router_text = (ROOT / "src/evm-rpc/src/method_router.rs").read_text(encoding="utf-8")
    http_server_text = (ROOT / "src/hl-node/src/http_server.rs").read_text(encoding="utf-8")
    artifacts_json_text = (ROOT / "provenance/artifacts.json").read_text(encoding="utf-8")
    cargo_lock_text = (ROOT / "src/hl-node/Cargo.lock").read_text(encoding="utf-8")

    router_methods = extract_router_methods(router_text)
    max_connections = extract_max_connections(http_server_text)
    backlog_bytes = read_target_backlog_bytes(ROOT / "artifacts/node/115/hl-node")

    check_report(
        report,
        router_methods=router_methods,
        max_connections=max_connections,
        backlog_bytes=backlog_bytes,
        log_text=log_text,
        artifacts_json_text=artifacts_json_text,
        cargo_lock_text=cargo_lock_text,
    )

    binary_status = (
        f"binary@0x{BACKLOG_FILE_OFFSET:x}={backlog_bytes.hex()}"
        if backlog_bytes is not None
        else "binary=not-present-or-pointer"
    )

    if args.self_test:
        controls = run_self_test(
            report,
            router_methods=router_methods,
            max_connections=max_connections,
            backlog_bytes=backlog_bytes,
            log_text=log_text,
            artifacts_json_text=artifacts_json_text,
            cargo_lock_text=cargo_lock_text,
        )
        print(
            f"OK: RE-012-i11361-evm-ops-w2 verified (29/29 EVM methods, MAX_CONNECTIONS=128, "
            f"{binary_status}, 6 telemetry points, {controls}/{controls} corruption controls rejected)"
        )
    else:
        print(
            f"OK: RE-012-i11361-evm-ops-w2 verified (29/29 EVM methods, MAX_CONNECTIONS=128, "
            f"{binary_status}, 6 telemetry points)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
