#!/usr/bin/env python3
"""Offline verification & SBOM/Dockerfile audit for RE-012-i3929-hl-node-docker-delivery (node #115)."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PERMISSIVE_TOKENS = ("MIT", "Apache-2.0", "BSD", "Zlib", "Unlicense", "ISC", "0BSD", "CC0", "Unicode")
COPYLEFT_TOKENS = ("GPL", "AGPL", "LGPL", "MPL", "SSPL", "BSL-1.1")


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


def check_dockerfile_text(text: str) -> list[str]:
    errors = []
    from_lines = [ln.strip() for ln in text.splitlines() if ln.strip().upper().startswith("FROM ")]
    if len(from_lines) < 2:
        errors.append("Dockerfile must have multi-stage builder + runtime FROM lines")
    for ln in from_lines:
        if "--platform=linux/amd64" not in ln:
            errors.append(f"FROM line missing --platform=linux/amd64: {ln}")
        if "@sha256:" not in ln:
            errors.append(f"FROM line missing immutable @sha256 digest pin: {ln}")
    if not any("rust:1.95.0" in ln for ln in from_lines):
        errors.append("Builder stage must pin rust:1.95.0")
    for req in ("--offline", "--locked", "--release", "collect-notices.sh", "/usr/share/doc/hl-node", "USER ", "VOLUME ", "HEALTHCHECK "):
        if req not in text:
            errors.append(f"Dockerfile missing required directive/flag: {req.strip()}")
    if re.search(r"^\s*USER\s+(0|root)\b", text, re.MULTILINE):
        errors.append("Dockerfile sets final USER to root/0")
    for forbidden in ("curl ", "wget ", "hl-visor", "hl-node.asc", "hyperliquid-dex/node/releases"):
        if forbidden in text:
            errors.append(f"Dockerfile contains forbidden download/proprietary token: {forbidden}")
    return errors


def check_license_spdx(lic: str | None, is_vendored: bool) -> str | None:
    if not lic:
        return "missing vendored license" if is_vendored else "missing first-party license"
    for bad in COPYLEFT_TOKENS:
        if bad in lic and not any(ok in lic for ok in PERMISSIVE_TOKENS):
            return f"non-permissive copyleft license: {lic}"
    if not any(ok in lic for ok in PERMISSIVE_TOKENS):
        return f"unrecognized non-permissive license: {lic}"
    return None


def collect_sbom(root: Path) -> dict:
    raw = subprocess.check_output(
        [
            "cargo",
            "metadata",
            "--offline",
            "--locked",
            "--format-version",
            "1",
            "--manifest-path",
            str(root / "src/hl-node/Cargo.toml"),
        ],
        text=True,
    )
    meta = json.loads(raw)
    src_root = (root / "src").resolve()
    packages = []
    linked_top_dirs = set()
    remote_sources = []
    vendored_missing_license = []
    first_party_missing_license = []
    license_errors = []

    for pkg in sorted(meta["packages"], key=lambda p: (p["name"], p["version"], p["manifest_path"])):
        mp = Path(pkg["manifest_path"]).resolve()
        rel = mp.relative_to(root).as_posix()
        is_vendored = "/vendor/" in rel
        if src_root in mp.parents:
            linked_top_dirs.add(mp.relative_to(src_root).parts[0])
        if pkg.get("source") is not None:
            remote_sources.append(pkg["name"])
        lic = pkg.get("license") or pkg.get("license_file")
        err = check_license_spdx(lic, is_vendored)
        if err:
            license_errors.append(f"{pkg['name']}: {err}")
        if not lic:
            if is_vendored:
                vendored_missing_license.append(pkg["name"])
            else:
                first_party_missing_license.append(pkg["name"])
        packages.append(
            {
                "name": pkg["name"],
                "version": pkg["version"],
                "manifest": rel,
                "kind": "vendored" if is_vendored else "first-party",
                "license": lic,
                "source": pkg.get("source"),
            }
        )

    return {
        "schema_version": 1,
        "issue": 3929,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "dockerfile_sha256": sha256_file(root / "src/hl-node/Dockerfile"),
        "cargo_toml_sha256": sha256_file(root / "src/hl-node/Cargo.toml"),
        "cargo_lock_sha256": sha256_file(root / "src/hl-node/Cargo.lock"),
        "total_locked_packages": len(packages),
        "linked_top_level_src_dirs": len(linked_top_dirs),
        "remote_source_packages": remote_sources,
        "vendored_missing_license": vendored_missing_license,
        "first_party_missing_license_count": len(first_party_missing_license),
        "first_party_missing_license": first_party_missing_license,
        "license_errors": license_errors,
        "packages": packages,
    }


def check_unsafe_forbid(root: Path) -> list[str]:
    errs = []
    for rel in ("src/hl-node/src/lib.rs", "src/hl-node/src/main.rs"):
        txt = (root / rel).read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in txt:
            errs.append(f"{rel} missing #![forbid(unsafe_code)]")
    for rs in sorted((root / "src/hl-node/src").rglob("*.rs")):
        txt = rs.read_text(encoding="utf-8")
        if "unsafe " in txt or "unsafe{" in txt:
            errs.append(f"unsafe token found in {rs.relative_to(root)}")
    return errs


MARKERS = (
    f"target_sha256={TARGET_SHA256}",
    "Reproducible binary SHA-256 MATCH!",
    "Reproducible notices MATCH!",
    "platform=linux/amd64 user=hluser",
    "uid=10000(hluser) gid=10000(hluser)",
    "notices_root_license=OK",
    "rust_stdlib_notices=7",
    " missing=0",
    "interfaces: lo\n",
    '"status":"ok"',
    '"specialStatuses":null',
    '"result":"0x3e6"',
    '"id":10',
    '"id":11',
    "413 Payload Too Large",
    "healthcheck_probe=OK",
    "rocksdb_shard=EvmState ",
    "rocksdb_shard=Exchange ",
    "rocksdb_shard=Rpc ",
    "visor_abci_state=OK",
    '"status":"shutting_down"',
    "Container exit code after /shutdown: 0",
    "Boot #2 restart exit code after /shutdown: 0",
    "Container exit code after SIGKILL: 137",
    "Post-SIGKILL recovery exit code after /shutdown: 0",
    "Negative control (corrupted lt_hashes.json) exit code: 4",
    "REPRO_DOCKER_ACCEPTANCE_PASSED",
)
LIBRARIES = ("libstdc++.so.6", "libssl.so.3", "libcrypto.so.3", "libgcc_s.so.1", "libm.so.6", "libc.so.6")
NATIVE = ("librocksdb-sys", "rocksdb", "bzip2-sys", "libz-sys", "lz4-sys", "zstd-sys", "openssl", "openssl-sys", "native-tls", "secp256k1-sys")


def check_logs(log: str, trades: str) -> list[str]:
    errors = [f"missing marker: {m}" for m in MARKERS if m not in log]
    errors += [f"library not resolved: {n}" for n in LIBRARIES if f"{n} => /lib/" not in log]
    errors += [f"no notice of {n}" for n in NATIVE if not re.search(rf"^native notice: {re.escape(n)}-\d", log, re.MULTILINE)]
    images = [re.findall(rf"^{k}_[12]=(\S+)$", log, re.MULTILINE) for k in ("image", "binary_sha256", "notices_sha256")]
    if [len(v) for v in images] != [2, 2, 2] or images[0][0] == images[0][1]:
        errors.append("two different images are required")
    elif len(set(images[1])) != 1 or len(set(images[2])) != 1:
        errors.append("the images differ in binary or notices")
    elif f"image {images[0][1]} " not in trades:
        errors.append("the sync run used another image")
    if not re.search(r"^source_commit=[0-9a-f]{40}$", log, re.MULTILINE):
        errors.append("no source commit")
    if "NO NOTICE" in log or "FAIL" in log or not trades.endswith("PASS\n") or "exit 4\n" not in trades:
        errors.append("a step failed")
    if len(re.findall(r"height 4 root (0x[0-9a-f]{64})", trades)) != 2 or len(set(re.findall(r"height 4 root (0x\w+)", trades))) != 1:
        errors.append("the restarted follower has another root")
    return errors


def verify(root: Path) -> dict:
    if sha256_file(root / TARGET_REL) != TARGET_SHA256:
        raise AssertionError("target node #115 SHA-256 mismatch")

    dockerfile_errs = check_dockerfile_text((root / "src/hl-node/Dockerfile").read_text(encoding="utf-8"))
    if dockerfile_errs:
        raise AssertionError(f"Dockerfile audit failed: {dockerfile_errs}")

    unsafe_errs = check_unsafe_forbid(root)
    if unsafe_errs:
        raise AssertionError(f"unsafe audit failed: {unsafe_errs}")

    sbom = collect_sbom(root)
    if sbom["remote_source_packages"]:
        raise AssertionError(f"Non-local remote dependencies found: {sbom['remote_source_packages']}")
    if sbom["vendored_missing_license"]:
        raise AssertionError(f"Vendored crates missing license: {sbom['vendored_missing_license']}")
    if sbom["license_errors"]:
        raise AssertionError(f"License errors: {sbom['license_errors']}")
    if sbom["first_party_missing_license_count"] != 0:
        raise AssertionError(
            f"First-party crates missing license: {sbom['first_party_missing_license']}"
        )
    if sbom["linked_top_level_src_dirs"] < 310:
        raise AssertionError(f"Expected >= 310 linked src/* dirs, got {sbom['linked_top_level_src_dirs']}")

    log_errors = check_logs(*((HERE / n).read_text(encoding="utf-8") for n in ("container-acceptance.log", "container-trades.log")))
    if log_errors:
        raise AssertionError(f"acceptance logs: {log_errors}")

    return sbom


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-sbom", action="store_true")
    args = parser.parse_args()
    root = find_repo_root(HERE)
    sbom = verify(root)
    if args.write_sbom:
        (HERE / "sbom.json").write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"VERIFIED: {sbom['total_locked_packages']} locked pkgs, "
        f"{sbom['linked_top_level_src_dirs']} linked src/* dirs, "
        f"0 remote deps, 0 vendored license gaps, "
        f"{sbom['first_party_missing_license_count']} remaining first-party manifest licenses"
    )


if __name__ == "__main__":
    main()
