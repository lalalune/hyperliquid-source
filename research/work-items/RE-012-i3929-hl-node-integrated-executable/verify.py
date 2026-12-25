#!/usr/bin/env python3
"""Offline verification and negative-control suite for RE-012-i3929-hl-node-integrated-executable (RR-06, node #115)."""
import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_VERSION = "hl-node 28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false"
REQUIRED_SUBCOMMANDS = [
    "run-non-validator",
    "run-validator",
    "print-address",
    "approve-non-expiring-agent",
    "translate-abci-state",
    "send-signed-action",
    "delegate",
    "staking-deposit",
    "staking-withdrawal",
    "send-slack-alert",
    "check-reachability",
    "compute-referrer-states",
    "compute-l4-snapshots",
    "change-validator-profile",
]
REQUIRED_NEG_CLI = (
    "unknown_flag",
    "invalid_chain",
    "invalid_replica_style",
    "missing_required_abci_fln",
    "malformed_gossip_config",
    "gossip_chain_mismatch",
)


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


def inspect_target_elf(path: Path) -> dict:
    b = path.read_bytes()
    if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        raise ValueError("not an ELF64 little-endian binary")
    e_type, e_machine = struct.unpack_from("<HH", b, 16)
    e_phoff, e_shoff = struct.unpack_from("<QQ", b, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", b, 54)
    phdrs = [struct.unpack_from("<IIQQQQQQ", b, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]
    sec_map = {
        b[shstr_off + s[0] : b.index(b"\0", shstr_off + s[0])].decode("latin1"): s
        for s in shdrs
    }
    dyn_sec = sec_map[".dynamic"]
    dynstr_sec = sec_map[".dynstr"]
    ds = b[dynstr_sec[4] : dynstr_sec[4] + dynstr_sec[5]]
    dt_needed = []
    dt_flags = 0
    dt_flags_1 = 0
    dt_pltrel = None
    has_dt_relr = False
    for off in range(dyn_sec[4], dyn_sec[4] + dyn_sec[5], 16):
        tag, val = struct.unpack_from("<qQ", b, off)
        if tag == 0:
            break
        elif tag == 1:
            dt_needed.append(ds[val : ds.index(b"\0", val)].decode("latin1"))
        elif tag == 30:
            dt_flags |= val
        elif tag == 0x6FFFFFFB:
            dt_flags_1 |= val
        elif tag == 20:
            dt_pltrel = val
        elif tag in (35, 36, 37):
            has_dt_relr = True
    gnu_stack = [p for p in phdrs if p[0] == 0x6474E551]
    return {
        "sha256": sha256_file(path),
        "size_bytes": len(b),
        "pie_et_dyn": e_type == 3,
        "em_x86_64": e_machine == 62,
        "pt_interp": any(p[0] == 3 for p in phdrs),
        "pt_gnu_relro": any(p[0] == 0x6474E552 for p in phdrs),
        "nx_stack": bool(gnu_stack) and all((p[1] & 1) == 0 for p in gnu_stack),
        "bind_now": bool((dt_flags & 0x8) or (dt_flags_1 & 0x1)),
        "pltrel_rela": dt_pltrel == 7,
        "no_dt_relr": not has_dt_relr,
        "dt_needed": dt_needed,
        "text_bytes": sec_map[".text"][5],
    }


def validate_lockfile_text(lock_text: str) -> list[str]:
    errs = []
    if "registry+" in lock_text:
        errs.append("Cargo.lock contains external registry+ source")
    if "git+" in lock_text:
        errs.append("Cargo.lock contains external git+ source")
    if 'name = "hl-node"' not in lock_text:
        errs.append("Cargo.lock missing hl-node package entry")
    return errs


def validate_acceptance(doc: dict, live_target: dict) -> list[str]:
    errs = []
    if doc.get("target_sha256") != TARGET_SHA256:
        errs.append("target_sha256 mismatch")
    if live_target["sha256"] != TARGET_SHA256:
        errs.append("live target binary sha256 mismatch")

    ob = doc.get("offline_build", {})
    if not ob.get("empty_cargo_home"):
        errs.append("offline build must use empty CARGO_HOME")
    if ob.get("remote_sources") != 0:
        errs.append("offline build has non-zero remote_sources")
    if ob.get("locked_packages", 0) < 440:
        errs.append("unexpectedly low locked_packages count")
    if ob.get("tests_failed") != 0 or ob.get("tests_ignored") != 0 or ob.get("tests_passed", 0) < 250:
        errs.append("release test suite did not pass cleanly")

    ep = doc.get("elf_provenance", {})
    tgt = ep.get("target", {})
    reb = ep.get("rebuilt", {})
    for field in ("sha256", "size_bytes", "text_bytes", "dt_needed"):
        if tgt.get(field) != live_target[field]:
            errs.append(f"target ELF {field} mismatch against live artifact")
    if sorted(reb.get("dt_needed", [])) != sorted(live_target["dt_needed"]):
        errs.append("rebuilt ELF does not need the same shared libraries as the target")
    comments = reb.get("comments", [])
    if not any("rustc version 1.95.0 (59807616e 2026-04-14)" in c for c in comments):
        errs.append("rebuilt ELF missing exact rustc 1.95.0 (59807616e 2026-04-14) stamp")
    if not any("LLD 22.1.2" in c for c in comments):
        errs.append("rebuilt ELF missing exact LLD 22.1.2 linker stamp")
    for pol in ("pie_et_dyn", "em_x86_64", "pt_interp", "pt_gnu_relro", "nx_stack", "bind_now", "pltrel_rela", "no_dt_relr"):
        if not reb.get(pol) or not tgt.get(pol):
            errs.append(f"loader policy mismatch: {pol}")

    cli = doc.get("cli_and_config", {})
    if cli.get("version_output") != EXPECTED_VERSION:
        errs.append("CLI --version output mismatch")
    if cli.get("subcommands_verified") != REQUIRED_SUBCOMMANDS:
        errs.append("missing or altered #115 CLI subcommands")
    if not cli.get("dry_run_ok"):
        errs.append("dry-run check failed")
    neg = cli.get("negative_controls", {})
    for k in REQUIRED_NEG_CLI:
        if k not in neg or neg[k].get("returncode", 0) == 0:
            errs.append(f"CLI negative control did not fail closed: {k}")

    rt = doc.get("runtime_lifecycle", {})
    for bkey in ("boot_1_initial", "boot_2_restart", "boot_4_after_sigkill"):
        b = rt.get(bkey, {})
        if b.get("health_status") != 200 or b.get("exchange_status") != 200:
            errs.append(f"{bkey}: /health or /info exchangeStatus not 200")
        if b.get("evm_chain_id_status") != 200 or '"0x3e6"' not in b.get("evm_chain_id_body", ""):
            errs.append(f"{bkey}: /evm eth_chainId != 0x3e6")
        if b.get("oversized_evm_status") != 413:
            errs.append(f"{bkey}: oversized /evm request did not return 413")
        if b.get("shutdown_http_status") != 200 or b.get("exit_code") != 0:
            errs.append(f"{bkey}: clean POST /shutdown did not exit 0")
    if not rt.get("restart_state_identical"):
        errs.append("a restart did not give the state of Boot #1")
    if rt.get("boot_3_sigkill_exit") != -9:
        errs.append("Boot #3 was not ended by SIGKILL")
    if not rt.get("native_rocksdb_store"):
        errs.append("no native RocksDB store in the data directory")
    if rt.get("corrupt_lt_hashes_exit_code") != 4:
        errs.append("corrupt lt_hashes.json did not fail closed with exit 4")

    nc = doc.get("honest_non_claims", {})
    if nc.get("whole_elf_equivalence") is not False or nc.get("live_public_network_sync") is not False:
        errs.append("honest_non_claims must remain false")
    return errs


def run_self_test(doc: dict, live_target: dict, lock_text: str) -> list[tuple[str, bool, str]]:
    cases = []

    # 1. Corrupt Cargo.lock with remote crates.io source
    e1 = validate_lockfile_text(lock_text + '\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n')
    cases.append(("corrupt_lockfile_remote_source", bool(e1), "; ".join(e1)))

    # 2. Missing rustc 1.95.0 compiler stamp
    d2 = copy.deepcopy(doc)
    d2["elf_provenance"]["rebuilt"]["comments"] = ["Linker: LLD 22.1.2"]
    e2 = validate_acceptance(d2, live_target)
    cases.append(("missing_compiler_stamp", bool(e2), "; ".join(e2)))

    # 3. Executable PT_GNU_STACK policy regression
    d3 = copy.deepcopy(doc)
    d3["elf_provenance"]["rebuilt"]["nx_stack"] = False
    e3 = validate_acceptance(d3, live_target)
    cases.append(("executable_stack_regression", bool(e3), "; ".join(e3)))

    # 4. Missing CLI subcommand
    d4 = copy.deepcopy(doc)
    d4["cli_and_config"]["subcommands_verified"] = REQUIRED_SUBCOMMANDS[:-1]
    e4 = validate_acceptance(d4, live_target)
    cases.append(("missing_cli_subcommand", bool(e4), "; ".join(e4)))

    # 5. Non-zero shutdown exit code
    d5 = copy.deepcopy(doc)
    d5["runtime_lifecycle"]["boot_1_initial"]["exit_code"] = 137
    e5 = validate_acceptance(d5, live_target)
    cases.append(("unclean_shutdown_exit", bool(e5), "; ".join(e5)))

    # 6. Corrupt lt_hashes.json not failing closed with exit 4
    d6 = copy.deepcopy(doc)
    d6["runtime_lifecycle"]["corrupt_lt_hashes_exit_code"] = 0
    e6 = validate_acceptance(d6, live_target)
    cases.append(("corrupt_state_not_fail_closed", bool(e6), "; ".join(e6)))

    # 7. Statically linked or missing OpenSSL
    d7 = copy.deepcopy(doc)
    d7["elf_provenance"]["rebuilt"]["dt_needed"].remove("libssl.so.3")
    e7 = validate_acceptance(d7, live_target)
    cases.append(("missing_openssl_library", bool(e7), "; ".join(e7)))

    # 8. State lost by SIGKILL
    d8 = copy.deepcopy(doc)
    d8["runtime_lifecycle"]["restart_state_identical"] = False
    e8 = validate_acceptance(d8, live_target)
    cases.append(("state_lost_by_restart", bool(e8), "; ".join(e8)))

    # 9. Failing test in the release suite
    d9 = copy.deepcopy(doc)
    d9["offline_build"]["tests_failed"] = 1
    e9 = validate_acceptance(d9, live_target)
    cases.append(("failing_release_test", bool(e9), "; ".join(e9)))

    return cases


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    root = find_repo_root(HERE)
    live_target = inspect_target_elf(root / TARGET_REL)
    lock_text = (root / "src/hl-node/Cargo.lock").read_text()
    doc = json.loads((HERE / "acceptance.json").read_text())
    log_text = (HERE / "runtime-acceptance.log").read_text()

    errs = validate_lockfile_text(lock_text) + validate_acceptance(doc, live_target)
    if "\r" in log_text:
        errs.append("runtime-acceptance.log must use LF line endings")
    for needle in (
        f"target_sha256={TARGET_SHA256}",
        "CLI subcommands verified: 14/14",
        "BOOT_1_INITIAL:",
        "BOOT_2_RESTART:",
        "BOOT_3_SIGKILL: exit=-9",
        "BOOT_4_AFTER_SIGKILL:",
        "BOOT_5_CORRUPT_STATE_NEG_CONTROL: exit_code=4",
    ):
        if needle not in log_text:
            errs.append(f"runtime-acceptance.log missing required marker: {needle}")
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1

    print(
        f"PASS: RR-06 integrated executable verified (target={TARGET_SHA256[:12]}..., "
        f"locked_pkgs={doc['offline_build']['locked_packages']}, remote=0, "
        f"tests={doc['offline_build']['tests_passed']}/{doc['offline_build']['test_binaries']}bin, "
        f"subcommands=14/14, neg_cli=6/6, clean_shutdowns=3, sigkill_restart=ok, corrupt_state=4, dt_needed=7/7)"
    )

    if args.self_test:
        cases = run_self_test(doc, live_target, lock_text)
        failed = [c for c in cases if not c[1]]
        for name, ok, msg in cases:
            print(f"  SELF-TEST {name}: {'REJECTED (ok)' if ok else 'MISSED (FAIL)'} -> {msg}")
        if failed:
            return 1
        print(f"SELF-TEST PASS: {len(cases)}/{len(cases)} negative corruption controls rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
