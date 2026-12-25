#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline verification and mutation-control harness for RE-006-i3915-perp-match-emulation-115.

Usage:
  python3 -Bu research/work-items/RE-006-i3915-perp-match-emulation-115/verify.py --check
  python3 -Bu research/work-items/RE-006-i3915-perp-match-emulation-115/verify.py --write
"""

import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

if sys.flags.optimize:
    raise SystemExit("verify.py must not be run with -O (assertions disabled)")

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))

import emulate as em  # noqa: E402
import x86_115 as x  # noqa: E402

TARGET_SHA256 = em.TARGET_SHA256
VECTORS_PATH = HERE / "vectors.jsonl"
MANIFEST_PATH = HERE / "MANIFEST.sha256"
CRATE_DIR = ROOT / "src" / "node115-orderbook"
MANIFEST_RE = re.compile(r"^([0-9a-f]{64})  (\S.*)$")

# Exact half-open [start, end) .eh_frame FDE bounds and SHA-256 digests on node #115.
PINNED_FDES = (
    ("insert_order_0x5901dd0", 0x5901DD0, 0x5905CE9, "69712a6423044cdfd8b9a5ddf17ffa1a7c6346381471234df8aa587d04e4b2c6"),
    ("match_step_0x5911dd0", 0x5911DD0, 0x591273F, "8013aaf47e0df72099d1aaee51090b7896d4a2c0815f2d36c7a37362ba4b2379"),
    ("link_resting_0x5911890", 0x5911890, 0x5911B27, "08e8b4239e731ee50d74c945e5fe6ae3f8e18d12a5ee8c6ab8725363260558b6"),
    ("cancel_order_0x58e0280", 0x58E0280, 0x58E06E0, "1fff7a3fc10833e7ed084b0ab34c1bf2bb73fbb3755c4217d60e0b956daa89df"),
    ("reduce_size_0x5192060", 0x5192060, 0x519223F, "0368814766cc5984f7e9ddb5d13f127f64cb111c08c930068654477172b8af98"),
    ("protected_addr_0x421a520", 0x421A520, 0x421A67B, "1cca9f56ea42750dc34140f648d5042af50cb1dcce518f3c484e693504851a3a"),
    ("tick_size_0x5a01110", 0x5A01110, 0x5A0130B, "d324d5eb2ee5d09e408a0bac48576a18e0ff186c770810f8fa016be099895c16"),
    ("ro_filter_0x5b7f350", 0x5B7F350, 0x5B7F72B, "11bb287e39b361014e13961408b302255ca42bcce1be6b9f595a034d76176f18"),
    ("max_trade_sz_0x447fe90", 0x447FE90, 0x44810CF, "615ce3aeb6a8c73768f9b8f9c6dede4a82c4d838a10d444d62b2b13351632c08"),
    ("price_band_0x4488e00", 0x4488E00, 0x44895EE, "811c80d7c06174504a73669d760882d837688952f8ab081a2d5c561579862bc2"),
    ("signed_pos_0x44895f0", 0x44895F0, 0x44896ED, "ddfc05291c223d752a264e95431ec7042fa97d95d46ee155f4188f48c9b6e7a9"),
    ("rest_margin_0x44875a0", 0x44875A0, 0x4487901, "cdddde3878c0d1ed742001c84cc8540250017865ec5d76cee7da93677302dfb2"),
    ("fee_quote_0x4487fa0", 0x4487FA0, 0x44881AD, "346857c683e30e7217d4a3a958c3684a77cb2d4042a6a0c6316354062256d83f"),
)

PINNED_RODATA = (
    ("tif_table_0x936ecc", 0x936ECC, 20, "31ab6652422346eab530eb3e888b58ee82d20972aa67c76fbc86dd309d5455ad"),
    ("maker_status_table_0x936ee0", 0x936EE0, 16, "956b4d4c15d285cacac9c6cef91d3b6beeada6f8d7bb7b3d1094876e8c034148"),
)

# 11 .text conditional-jump inversions across 0x5901dd0 and 0x5911dd0.
TEXT_MUTATIONS = (
    ("tif_ioc_cross_check", 0x59025BB, "rejected_alo_and_ioc_basic"),
    ("tif_alo_cross_check", 0x59025CB, "rejected_alo_and_ioc_basic"),
    ("price_cap_1e15_check", 0x590265D, "rejected_admission_cap_tick_notional_band_and_cloid"),
    ("min_notional_check", 0x590297F, "rejected_admission_cap_tick_notional_band_and_cloid"),
    ("post_sweep_ioc_zero_fill", 0x5904177, "rejected_ioc_self_trade_only"),
    ("post_fill_ro_reconcile_gate", 0x590463B, "reduce_only_post_fill_queue_trim"),
    ("self_trade_equal_user", 0x5911EA4, "rejected_ioc_self_trade_only"),
    ("protected_vault_check", 0x5911EC7, "rejected_ioc_protected_vault_self_trade"),
    ("resting_ro_wrong_side", 0x5911F83, "reduce_only_mid_sweep_flip"),
    ("maker_max_trade_sz_clip", 0x59120D6, "rejected_fill_maker_and_taker_margin"),
    ("taker_max_trade_sz_clip", 0x59121B3, "rejected_fill_maker_and_taker_margin"),
)

# 4 surgical Rust mutations on src/node115-orderbook/src/matching.rs (isolated tempdir copy).
RUST_MUTATIONS = (
    (
        "rust_revert_bug1_post_sweep_ioc_zero_fill",
        "if is_ioc && fills.is_empty() {",
        "if false && is_ioc && fills.is_empty() {",
    ),
    (
        "rust_revert_bug2_post_fill_ro_reconcile",
        "if self.kind == BookKind::Perp && !fills.is_empty() {",
        "if false && self.kind == BookKind::Perp && !fills.is_empty() {",
    ),
    (
        "rust_break_would_cross_bid_equality",
        "Side::Bid => best.raw() <= limit_px.raw(),",
        "Side::Bid => best.raw() < limit_px.raw(),",
    ),
    (
        "rust_break_protected_vault_self_trade",
        "|| (is_privileged_open_order_address(&req.user)",
        "&& (is_privileged_open_order_address(&req.user)",
    ),
)


def require(ok, message):
    if type(ok) is not bool:
        raise ValueError("requirement condition must be exact bool")
    if type(message) is not str:
        raise ValueError("requirement message must be exact str")
    if not ok:
        raise AssertionError(message)


def sha256_file(path):
    h = hashlib.sha256()
    with pathlib.Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def invert_jcc(mem, va):
    b0 = mem.bytes_at(va, 1)[0]
    if 0x70 <= b0 <= 0x7F:
        return {va: b0 ^ 1}
    b1 = mem.bytes_at(va + 1, 1)[0]
    require(bool(b0 == 0x0F and 0x80 <= b1 <= 0x8F), f"not a conditional jump at {va:#x}")
    return {va + 1: b1 ^ 1}


def swap_rodata_u32(mem, base, idx_a, idx_b):
    off_a = base + 4 * idx_a
    off_b = base + 4 * idx_b
    bytes_a = mem.bytes_at(off_a, 4)
    bytes_b = mem.bytes_at(off_b, 4)
    require(bool(bytes_a != bytes_b), f"identical rodata slots at {base:#x}[{idx_a},{idx_b}]")
    patch = {}
    for i in range(4):
        patch[off_a + i] = bytes_b[i]
        patch[off_b + i] = bytes_a[i]
    return patch


def verify_binary_anchors(image):
    elf_sha = hashlib.sha256(image.blob).hexdigest()
    require(bool(elf_sha == TARGET_SHA256), f"ELF SHA-256 mismatch: {elf_sha}")
    print(f"elf: sha256={elf_sha} OK")

    mem = x.Memory(image)
    for name, start, end, want_sha in PINNED_FDES:
        actual_end = image.fde_ends.get(start)
        require(bool(actual_end == end), f"FDE end mismatch for {name}: got {actual_end}, want {end:#x}")
        got_sha = hashlib.sha256(mem.bytes_at(start, end - start)).hexdigest()
        require(bool(got_sha == want_sha), f"FDE digest mismatch for {name}: got {got_sha}")
        print(f"fde: {name} [{start:#x}, {end:#x}) len={end - start} sha256={got_sha[:16]} OK")

    for name, va, size, want_sha in PINNED_RODATA:
        got_sha = hashlib.sha256(mem.bytes_at(va, size)).hexdigest()
        require(bool(got_sha == want_sha), f"rodata digest mismatch for {name}: got {got_sha}")
        print(f"rodata: {name} [{va:#x}, {va + size:#x}) len={size} sha256={got_sha[:16]} OK")
    return mem


def verify_elf_mutations(image, mem, baseline_rows):
    by_name = {name: (users, ops) for name, users, ops in em.scenarios()}
    base_by_scenario = {}
    for row in baseline_rows:
        base_by_scenario.setdefault(row["scenario"], []).append(row)

    # 1. Verify 11 .text conditional-jump inversions.
    for label, va, scenario in TEXT_MUTATIONS:
        users, ops = by_name[scenario]
        base_w, base_sc = em.run_scenario(image, scenario, users, ops)
        require(bool(base_sc == base_by_scenario[scenario]), f"baseline drift in {scenario}")
        require(bool(va in base_w.seen), f"mutation site {label} ({va:#x}) was never executed in {scenario}")
        patch = invert_jcc(mem, va)
        outcome = "differs"
        try:
            _, mut_sc = em.run_scenario(image, scenario, users, ops, patches=patch)
            changed = mut_sc != base_sc
        except Exception as exc:
            changed = True
            outcome = f"halts({type(exc).__name__})"
        require(bool(changed), f"undetected .text mutation {label} at {va:#x}")
        print(f"elf_mut: {label} va={va:#x} scenario={scenario} -> {outcome} OK")

    # 2. Verify 3 .rodata jump-table swaps across 0x936ecc and 0x936ee0.
    rodata_tests = (
        ("rodata_tif_table_0x936ecc", 0x936ECC, 0, 2, "rejected_alo_and_ioc_basic"),
        ("rodata_maker_status_0x936ee0_margin_ro", 0x936EE0, 0, 1, "rejected_fill_maker_and_taker_margin"),
        ("rodata_maker_status_0x936ee0_ro_stp", 0x936EE0, 1, 2, "rejected_ioc_self_trade_only"),
    )
    for label, base, ia, ib, scenario in rodata_tests:
        users, ops = by_name[scenario]
        base_sc = base_by_scenario[scenario]
        patch = swap_rodata_u32(mem, base, ia, ib)
        outcome = "differs"
        try:
            _, mut_sc = em.run_scenario(image, scenario, users, ops, rodata_patches=patch)
            changed = mut_sc != base_sc
        except Exception as exc:
            changed = True
            outcome = f"halts({type(exc).__name__})"
        require(bool(changed), f"undetected .rodata mutation {label} at {base:#x}")
        print(f"elf_mut: {label} va={base:#x} swap=[{ia},{ib}] scenario={scenario} -> {outcome} OK")


def verify_rust_crosscheck_and_mutations():
    # 1. Run real repo Rust integration test.
    cmd = [
        "cargo",
        "test",
        "--offline",
        "--locked",
        "--manifest-path",
        str(CRATE_DIR / "Cargo.toml"),
        "--test",
        "perp_match_emulation_115",
    ]
    res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    require(bool(res.returncode == 0), f"Rust cross-check failed:\n{res.stdout}\n{res.stderr}")
    passed = sum(1 for line in res.stdout.splitlines() if line.startswith("test ") and line.endswith("... ok"))
    require(bool(passed == 4), f"expected 4 passing Rust tests, got {passed}")
    print(f"rust_crosscheck: node115-orderbook perp_match_emulation_115 passed={passed}/4 OK")

    # 2. Run 4 isolated Rust mutation controls in a temporary crate copy.
    with tempfile.TemporaryDirectory(prefix="re006_i3915_rust_mut_") as tmp:
        tmp_dir = pathlib.Path(tmp)
        tmp_crate = tmp_dir / "crate"
        tmp_target = tmp_dir / "target"
        tmp_crate.mkdir()
        shutil.copytree(CRATE_DIR / "src", tmp_crate / "src")
        (tmp_crate / "tests").mkdir()
        shutil.copy2(
            CRATE_DIR / "tests" / "perp_match_emulation_115.rs",
            tmp_crate / "tests" / "perp_match_emulation_115.rs",
        )
        shutil.copy2(CRATE_DIR / "Cargo.lock", tmp_crate / "Cargo.lock")

        # Rewrite relative path deps and include_str! to absolute repo paths inside the temp copy.
        cargo_toml = (CRATE_DIR / "Cargo.toml").read_text()
        cargo_toml = cargo_toml.replace('path = "../', f'path = "{ROOT / "src"}/')
        (tmp_crate / "Cargo.toml").write_text(cargo_toml)

        test_rs = (tmp_crate / "tests" / "perp_match_emulation_115.rs").read_text()
        test_rs = test_rs.replace("../../../research/", f"{ROOT / 'research'}/")
        (tmp_crate / "tests" / "perp_match_emulation_115.rs").write_text(test_rs)

        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(tmp_target)
        mut_cmd = [
            "cargo",
            "test",
            "--offline",
            "--locked",
            "--manifest-path",
            str(tmp_crate / "Cargo.toml"),
            "--test",
            "perp_match_emulation_115",
        ]

        # Confirm clean temp baseline passes before mutating.
        base_run = subprocess.run(mut_cmd, cwd=tmp_crate, env=env, capture_output=True, text=True)
        require(bool(base_run.returncode == 0), f"temp Rust baseline failed:\n{base_run.stdout}\n{base_run.stderr}")

        matching_path = tmp_crate / "src" / "matching.rs"
        original_src = matching_path.read_text()
        for label, needle, repl in RUST_MUTATIONS:
            count = original_src.count(needle)
            require(bool(count == 1), f"mutation needle {label} matched {count} times (expected 1)")
            mutated_src = original_src.replace(needle, repl, 1)
            matching_path.write_text(mutated_src)
            try:
                m_run = subprocess.run(mut_cmd, cwd=tmp_crate, env=env, capture_output=True, text=True)
            finally:
                matching_path.write_text(original_src)
            require(
                bool(m_run.returncode == 101 and "test result: FAILED." in m_run.stdout),
                f"undetected or non-compiling Rust mutant {label} (rc={m_run.returncode}):\n"
                f"{m_run.stdout}\n{m_run.stderr}",
            )
            print(f"rust_mut: {label} -> detected(exit={m_run.returncode}, test_failed) OK")


def verify_manifest():
    require(bool(MANIFEST_PATH.is_file()), "missing MANIFEST.sha256")
    checked = 0
    saw_offline_log = False
    for line in MANIFEST_PATH.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        m = MANIFEST_RE.match(line)
        require(bool(m is not None), f"malformed MANIFEST.sha256 line: {line}")
        want, rel = m.groups()
        if rel == "offline.log":
            saw_offline_log = True
            continue
        target = (HERE / rel).resolve()
        require(bool(target.is_relative_to(ROOT) and target.is_file()), f"invalid manifest target: {rel}")
        got = sha256_file(target)
        require(bool(got == want), f"manifest digest mismatch for {rel}: got {got}, want {want}")
        checked += 1
    require(bool(saw_offline_log), "MANIFEST.sha256 missing offline.log entry")
    require(bool(checked >= 6), f"expected >= 6 non-log manifest entries, got {checked}")
    print(f"manifest: verified={checked} non-log entries (offline.log entry present) OK")


def verify_vectors_exact(actual_text, expected_text):
    require(bool(actual_text == expected_text), "vectors.jsonl drifted from live #115 emulation")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify vectors, mutations, Rust parity, and manifest")
    ap.add_argument("--write", action="store_true", help="rewrite vectors.jsonl from live emulation")
    args = ap.parse_args()

    image = x.load_image()
    mem = verify_binary_anchors(image)

    rows, total_steps, hit_fdes, stubbed, _ = em.run_all(image)
    require(bool(len(em.scenarios()) == 18), "expected 18 scenarios")
    require(bool(len(rows) == 100), "expected 100 emulated operations")
    for name, start, _, _ in PINNED_FDES:
        require(bool(start in hit_fdes), f"core FDE {name} ({start:#x}) not reached during emulation")
    require(bool("overflow_log" not in stubbed), "unexpected overflow diagnostic log stub hit")

    rendered = em.format_jsonl(rows)
    vec_sha = hashlib.sha256(rendered.encode()).hexdigest()

    if args.write:
        VECTORS_PATH.write_text(rendered)
    else:
        require(bool(VECTORS_PATH.is_file()), "missing vectors.jsonl")
        verify_vectors_exact(VECTORS_PATH.read_text(), rendered)
        # In-memory vector tampering control: invoke the exact verifier on a mutated fixture.
        tampered = rendered.replace('"sz":500', '"sz":499', 1)
        require(bool(tampered != rendered), "tampered fixture must differ from baseline")
        tamper_caught = False
        try:
            verify_vectors_exact(tampered, rendered)
        except AssertionError:
            tamper_caught = True
        require(bool(tamper_caught), "verify_vectors_exact failed to reject tampered vectors.jsonl")
        print("vector_tamper_control: detected OK")

    print(
        f"emulation: scenarios={len(em.scenarios())} ops={len(rows)} "
        f"instructions={total_steps} fdes={len(hit_fdes)} vectors_sha256={vec_sha} OK"
    )
    print(f"stubs: {stubbed}")

    verify_elf_mutations(image, mem, rows)
    verify_rust_crosscheck_and_mutations()
    if not args.write:
        verify_manifest()
    print("verify: ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
