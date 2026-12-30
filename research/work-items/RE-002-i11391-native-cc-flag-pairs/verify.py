#!/usr/bin/env python3
"""Offline verifier for RE-002-i11391-native-cc-flag-pairs.

Checks pairs.json, re-derives the whole-image native-library ELF audit and all
seven witness FDEs directly from artifacts/node/115/hl-node, runs single-byte
corruption controls against every witness FDE, checks all pair-build
inequalities, and verifies MANIFEST.sha256. Optionally re-checks an independent
rebuild JSON via --rebuild-json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PKT = Path(__file__).resolve().parent
TARGET = ROOT / "artifacts/node/115/hl-node"
EXPECTED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105_896_032

sys.path.insert(0, str(ROOT / "tools"))
import fde_extents


def parse_sections(data: bytes) -> dict[str, tuple[int, ...]]:
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    def sh(i):
        return struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
    shstr_off = sh(e_shstrndx)[4]
    out = {}
    for i in range(e_shnum):
        h = sh(i)
        end = data.index(b"\x00", shstr_off + h[0])
        out[data[shstr_off + h[0]:end].decode()] = h
    return out


def verify_witnesses(data: bytes, secs: dict, fde_by_start: dict, witnesses: list[dict]) -> int:
    text_va, text_off = secs[".text"][3], secs[".text"][4]
    for w in witnesses:
        va = int(w["start"], 16)
        end_va = int(w["end"], 16)
        row = fde_by_start.get(va)
        if row is None or row["end"] != end_va:
            raise AssertionError(f"Witness FDE extent mismatch at {w['start']}")
        off = text_off + (va - text_va)
        body = data[off: off + w["length"]]
        if hashlib.sha256(body).hexdigest() != w["sha256"]:
            raise AssertionError(f"Witness SHA-256 mismatch at {w['start']}")
        if (body[:4] == b"\xf3\x0f\x1e\xfa") != w["has_endbr64"]:
            raise AssertionError(f"Witness endbr64 mismatch at {w['start']}")
    return len(witnesses)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild-json", type=Path, help="Optional fresh run_pairs.py JSON to cross-check")
    args = ap.parse_args()

    doc = json.loads((PKT / "pairs.json").read_text())
    data = TARGET.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert len(data) == EXPECTED_SIZE and digest == EXPECTED_SHA256, "target digest/size mismatch"
    assert doc["target"]["sha256"] == EXPECTED_SHA256

    secs = parse_sections(data)
    text_va, text_off, text_sz = secs[".text"][3], secs[".text"][4], secs[".text"][5]
    _summary, fdes, _gaps = fde_extents.fde_extents(data)
    fde_by_start = {row["start"]: row for row in fdes}

    # 1. Re-derive witnesses + corruption controls
    n_wit = verify_witnesses(data, secs, fde_by_start, doc["witnesses"])
    caught = 0
    for w in doc["witnesses"]:
        bad = dict(w)
        bad["sha256"] = ("0" if w["sha256"][0] != "0" else "1") + w["sha256"][1:]
        try:
            verify_witnesses(data, secs, fde_by_start, [bad])
        except AssertionError:
            caught += 1
        else:
            raise AssertionError(f"Corruption control failed to catch witness {w['start']}")
    assert caught == n_wit

    # 2. Re-derive whole-image native-library audit
    bw = json.loads((ROOT / "research/byte-windows.json").read_text())
    nat_starts, all_starts = set(), set()
    for w in bw.get("windows", []):
        if w.get("target") == "node115" and w.get("comparison_mode") != "extent-mismatch":
            all_starts.add(w["start"])
    for shf in bw.get("shards", []):
        d = json.loads((ROOT / shf).read_text())
        for w in (d if isinstance(d, list) else d.get("windows", [])):
            if w.get("target") == "node115" and w.get("comparison_mode") != "extent-mismatch":
                all_starts.add(w["start"])
                if w.get("dependency") == "native-libraries":
                    nat_starts.add(w["start"])

    endbr_total = sum(
        1 for row in fdes
        if text_va <= row["start"] < text_va + text_sz
        and data[text_off + (row["start"] - text_va): text_off + (row["start"] - text_va) + 4] == b"\xf3\x0f\x1e\xfa"
    )
    endbr_native = sum(
        1 for row in fdes
        if row["start"] in nat_starts
        and text_va <= row["start"] < text_va + text_sz
        and data[text_off + (row["start"] - text_va): text_off + (row["start"] - text_va) + 4] == b"\xf3\x0f\x1e\xfa"
    )
    span_total = sum(1 for row in fdes if 0x5d0ed60 <= row["start"] < 0x63f0a00)
    span_uncomp = sum(1 for row in fdes if 0x5d0ed60 <= row["start"] < 0x63f0a00 and row["start"] not in all_starts)

    audit = doc["whole_image_native_audit"]
    assert endbr_total == audit["endbr64_fdes_total"] == 9094
    assert endbr_native == audit["endbr64_fdes_in_native_libraries"] == 9094
    assert span_total == audit["native_span_fdes_total"] == 12347
    assert span_uncomp == 0

    # Dynamic imports check (OpenSSL, glibc allocator proving _rjem_ prefix, hardening *_chk)
    dynstr = data[secs[".dynstr"][4]:secs[".dynstr"][4] + secs[".dynstr"][5]]
    dynsym = data[secs[".dynsym"][4]:secs[".dynsym"][4] + secs[".dynsym"][5]]
    und = set()
    for off in range(0, len(dynsym), 24):
        st_name, _info, _other, st_shndx, _val, _sz = struct.unpack_from("<IBBHQQ", dynsym, off)
        if st_shndx == 0 and st_name:
            end = dynstr.index(b"\x00", st_name)
            und.add(dynstr[st_name:end].decode("utf-8", "replace"))
    assert sorted(n for n in und if n in ("malloc", "free", "calloc", "realloc", "posix_memalign")) == audit["dynamic_glibc_allocator_imports"]
    assert sorted(n for n in und if "_chk" in n) == audit["dynamic_hardening_imports"]
    assert len([n for n in und if n.startswith((
        "SSL_", "EVP_", "X509_", "BIO_", "ERR_", "CRYPTO_", "OPENSSL_", "PEM_",
        "PKCS", "ASN1_", "BN_", "EC_", "RSA_", "SHA", "HMAC_", "RAND_", "TLS_",
        "sk_", "i2d_", "d2i_",
    ))]) == audit["dynamic_openssl_import_count"] == 57

    # 3. Pair-build assertions
    assert doc["two_build_determinism"]["byte_identical"] is True
    sa, sb = doc["suite_a"], doc["suite_b"]
    for k in (
        "O2", "O1", "Os", "no-cet", "no-ssp", "ssp-basic", "ssp-all",
        "fortify0", "fortify2", "fno-omit-fp", "fpie", "no-pic",
        "mpopcnt", "march-v2", "march-v3", "rocksdb-sse42",
        "no-exceptions", "no-rtti", "no-ndebug", "cxx20",
        "no-func-sections", "rocksdb-no-comp", "secp-no-recovery",
        "secp-lowmemory", "bzip2-with-stdio",
    ):
        assert sa[k]["lost_vs_base"] > 0, f"Suite A {k} did not lose FDEs"
        assert sa[k]["matched_fdes"] < sa["base"]["matched_fdes"], f"Suite A {k} not strictly worse than base"
    for k in (
        "no-stats", "no-prof", "disable-ie-tls", "bg-false", "bg-true",
        "enable-debug", "O2", "no-cet", "no-ssp", "ssp-all",
        "fortify0", "fortify2", "fno-omit-fp", "mpopcnt",
    ):
        assert sb[k]["lost_vs_base"] > 0, f"Suite B {k} did not lose FDEs"
        assert sb[k]["matched_fdes"] < sb["base"]["matched_fdes"], f"Suite B {k} not strictly worse than base"

    if args.rebuild_json:
        fresh = json.loads(args.rebuild_json.read_text())
        assert fresh["suite_a"] == sa and fresh["suite_b"] == sb, "Rebuild JSON differs from committed pairs.json"

    # 4. Check MANIFEST.sha256 if present
    manifest = PKT / "MANIFEST.sha256"
    if manifest.exists():
        assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in manifest.read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'offline.log', 'pairs.json', 'run_pairs.py', 'verify.py']
        for line in manifest.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            exp_h, rel = line.split(None, 1)
            got_h = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            assert got_h == exp_h, f"MANIFEST mismatch for {rel}: {got_h} != {exp_h}"

    print(
        f"RE-002-i11391-native-cc-flag-pairs PASS: "
        f"{n_wit}/{n_wit} witnesses + {caught}/{n_wit} controls, "
        f"endbr64 {endbr_native}/{endbr_total}, native span {span_total} (0 uncompared), "
        f"Suite A {sa['base']['matched_fdes']} FDEs ({len(sa)} variants), "
        f"Suite B {sb['base']['matched_fdes']} FDEs ({len(sb)} variants)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
