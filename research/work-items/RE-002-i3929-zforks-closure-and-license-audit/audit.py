#!/usr/bin/env python3
"""RE-002 #3929: Binary-backed RR-02/RR-05 closure and license audit for all 8 node #115 z_forks.

Static only. Authenticates target #115 (a6e2897c...b5301) and cross-checks all 8 z_forks
recorded in RE-002-build-provenance/provenance-115.json, RE-002-node115-private-forks-provenance,
RE-002-node115-private-forks-patch-analysis, live research/byte-windows/*.json, and src/.
"""
from __future__ import annotations

import argparse
import bisect
import copy
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
HERE = pathlib.Path(__file__).resolve().parent
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PERMISSIVE_LICENSES = frozenset({"MIT", "MIT OR Apache-2.0", "Apache-2.0 OR MIT", "Apache-2.0"})

# Upstream base license metadata (verified from crates.io/upstream manifests of each pinned base).
FORK_SPECS = {
    "bincode-fork": {
        "upstream_crate": "bincode",
        "upstream_version_basis": "2.0.0 / 2.0.1",
        "upstream_spdx": "MIT",
        "source_reconstructed": True,
        "local_crate_path": "src/bincode-fork",
        "rr02_state": "reconstructed_and_verified",
    },
    "hyper-fork": {
        "upstream_crate": "hyper",
        "upstream_version_basis": "0.14.16",
        "upstream_spdx": "MIT",
        "source_reconstructed": True,
        "local_crate_path": "src/hyper-fork",
        "rr02_state": "reconstructed_fdes_open",
    },
    "hyper-tls-fork": {
        "upstream_crate": "hyper-tls",
        "upstream_version_basis": "0.5.0",
        "upstream_spdx": "MIT OR Apache-2.0",
        "source_reconstructed": True,
        "local_crate_path": "src/hyper-tls-fork",
        "rr02_state": "reconstructed_and_verified",
    },
    "reth-chainspec": {
        "upstream_crate": "reth-chainspec",
        "upstream_version_basis": "reth v2.3.0 / v2.4.1 (revm 40.0.3 era)",
        "upstream_spdx": "MIT OR Apache-2.0",
        "source_reconstructed": True,
        "local_crate_path": "src/reth-chainspec",
        "rr02_state": "reconstructed_and_verified",
    },
    "reth-ethereum-forks": {
        "upstream_crate": "reth-ethereum-forks",
        "upstream_version_basis": "reth v2.3.0 / v2.4.1",
        "upstream_spdx": "MIT OR Apache-2.0",
        "source_reconstructed": True,
        "local_crate_path": "src/reth-ethereum-forks",
        "rr02_state": "reconstructed_and_verified",
    },
    "reth-rpc-eth-types": {
        "upstream_crate": "reth-rpc-eth-types",
        "upstream_version_basis": "reth v2.3.0 / v2.4.1",
        "upstream_spdx": "MIT OR Apache-2.0",
        "source_reconstructed": True,
        "local_crate_path": "src/reth-rpc-eth-types",
        # 0x171f7e0 and 0x2a1fd20 are matched by packet harnesses, not by building the local crate.
        "rr02_state": "fdes_matched_by_harness",
    },
    "reth-rpc-server-types": {
        "upstream_crate": "reth-rpc-server-types",
        "upstream_version_basis": "reth v2.3.0 / v2.4.1",
        "upstream_spdx": "MIT OR Apache-2.0",
        "source_reconstructed": True,
        "local_crate_path": "src/reth-rpc-server-types",
        "rr02_state": "reconstructed_and_verified",
    },
    "revm-precompile": {
        "upstream_crate": "revm-precompile",
        "upstream_version_basis": "36.0.0 / 36.0.1 (revm 40.0.3 era)",
        "upstream_spdx": "MIT",
        "source_reconstructed": True,
        "local_crate_path": "src/revm-precompile",
        "rr02_state": "reconstructed_and_verified",
    },
}


def load_json(path: pathlib.Path) -> dict:
    def _unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r} in {path}")
            out[k] = v
        return out
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)


def _check_local_crate(repo_root: pathlib.Path, rel_path: str) -> dict:
    crate_dir = repo_root / rel_path
    toml_path = crate_dir / "Cargo.toml"
    lock_path = crate_dir / "Cargo.lock"
    if not toml_path.is_file():
        raise ValueError(f"missing Cargo.toml at {rel_path}")
    toml_text = toml_path.read_text(encoding="utf-8")
    m = re.search(r"(?m)^\s*license\s*=\s*\"([^\"]+)\"", toml_text)
    if not m:
        raise ValueError(f"missing package.license in {rel_path}/Cargo.toml")
    ext_sources = []
    if lock_path.is_file():
        for line in lock_path.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("source = ") and ("registry+" in line or "git+" in line):
                ext_sources.append(line.strip())
    return {
        "path": rel_path,
        "license": m.group(1),
        "has_cargo_lock": lock_path.is_file(),
        "external_lock_sources": ext_sources,
    }


def load_registry_windows(repo_root: pathlib.Path) -> list[dict]:
    sys.path.insert(0, str(repo_root / "tools"))
    try:
        import byte_progress
    finally:
        sys.path.pop(0)
    reg = byte_progress.load_registry(repo_root)
    windows = [w for w in reg["windows"] if w.get("target") == "node115"]
    if len(windows) != len(reg["windows"]):
        raise ValueError("registry holds non-node115 windows; audit is bound to #115 only")
    return windows


def covered_bytes(intervals: list[tuple[int, int]], start: int, end: int) -> int:
    """Bytes of [start, end) covered by the union of sorted (start, end) intervals."""
    i = bisect.bisect_left(intervals, (start, -1))
    while i > 0 and intervals[i - 1][1] > start:
        i -= 1
    got, cur = 0, start
    for a, b in intervals[i:]:
        if a >= end:
            break
        lo, hi = max(a, cur), min(b, end)
        if hi > lo:
            got += hi - lo
            cur = hi
    return got


def require_full_cover(intervals: list[tuple[int, int]], start: int, end: int) -> None:
    if covered_bytes(sorted(intervals), start, end) != end - start:
        raise ValueError(f"FDE {start:#x}..{end:#x} not fully covered")


def build_audit(repo_root: pathlib.Path) -> dict:
    artifacts = load_json(repo_root / "provenance/artifacts.json")
    node115_sha = None
    for entry in artifacts.get("files", []):
        if entry.get("path") == "artifacts/node/115/hl-node":
            node115_sha = entry.get("sha256")
            break
    if node115_sha != TARGET_SHA256:
        raise ValueError(f"artifacts.json node #115 sha256 mismatch: {node115_sha}")

    prov115 = load_json(repo_root / "research/work-items/RE-002-build-provenance/provenance-115.json")
    provenance_forks = sorted(
        f["value"] for f in prov115.get("facts", []) if f.get("key") == "crate.z_forks_dir"
    )
    fork_prov = load_json(repo_root / "research/work-items/RE-002-node115-private-forks-provenance/records.json")
    patch_ana = load_json(repo_root / "research/work-items/RE-002-node115-private-forks-patch-analysis/records.json")
    patch_by_fork = {row["fork"]: row for row in patch_ana["fork_patch_matrix"]}

    # The registry is the index research/byte-windows.json plus the shards it lists;
    # the index also carries inline windows.  Read it with the canonical loader so
    # that inline windows count (a shard-only glob missed 104 matched fork FDEs).
    registry = load_registry_windows(repo_root)
    matched_windows = {}
    for w in registry:
        matched_windows.setdefault(w["start"], []).append(w)
    intervals = sorted((w["start"], w["end"]) for w in registry)

    forks_out = []
    tot_fdes = tot_matched = tot_raw = tot_reloc = tot_bytes = tot_matched_bytes = 0
    reconstructed_count = 0

    for name in provenance_forks:
        if name not in FORK_SPECS:
            raise ValueError(f"unclassified z_fork in provenance-115: {name}")
        spec = FORK_SPECS[name]
        pinfo = fork_prov["forks"][name]
        painfo = patch_by_fork[name]

        fdes = {}
        for loc in pinfo["locations"]:
            tag = f"{loc['file']}:{loc['line']}:{loc['col']}"
            for x in loc.get("xref_sites", []):
                s, e = int(x["fde_start"], 16), int(x["fde_end"], 16)
                if e <= s:
                    raise ValueError(f"invalid FDE span {s:#x}..{e:#x}")
                rec = fdes.setdefault(s, {"end": e, "locations": set()})
                rec["locations"].add(tag)

        # An FDE counts as compared only when registry windows cover all of its bytes.
        cov = {s: covered_bytes(intervals, s, fdes[s]["end"]) for s in fdes}
        matched_starts = sorted(s for s in fdes if cov[s] == fdes[s]["end"] - s)
        unmatched_starts = sorted(s for s in fdes if cov[s] != fdes[s]["end"] - s)
        raw_starts = [
            s for s in matched_starts
            if any(
                w["end"] == fdes[s]["end"]
                and w.get("target_body_sha256") == w.get("source", {}).get("body_sha256")
                for w in matched_windows.get(s, [])
            )
        ]
        reloc_starts = [
            s for s in matched_starts
            if s not in raw_starts
            and any(w["end"] == fdes[s]["end"] and "relocations" in w for w in matched_windows.get(s, []))
        ]
        f_bytes = sum(fdes[s]["end"] - s for s in fdes)
        m_bytes = sum(fdes[s]["end"] - s for s in matched_starts)

        tot_fdes += len(fdes)
        tot_matched += len(matched_starts)
        tot_raw += len(raw_starts)
        tot_reloc += len(reloc_starts)
        tot_bytes += f_bytes
        tot_matched_bytes += m_bytes

        local_crate = None
        if spec["source_reconstructed"]:
            local_crate = _check_local_crate(repo_root, spec["local_crate_path"])
            reconstructed_count += 1

        unmatched_list = [
            {
                "fde_start": f"{s:#x}",
                "fde_end": f"{fdes[s]['end']:#x}",
                "size": fdes[s]["end"] - s,
                "covered_bytes": cov[s],
                "locations": sorted(fdes[s]["locations"])[:4],
            }
            for s in unmatched_starts
        ]

        forks_out.append({
            "fork": name,
            "upstream_crate": spec["upstream_crate"],
            "upstream_version_basis": spec["upstream_version_basis"],
            "upstream_spdx": spec["upstream_spdx"],
            "permissive_license": spec["upstream_spdx"] in PERMISSIVE_LICENSES,
            "source_reconstructed": spec["source_reconstructed"],
            "local_crate": local_crate,
            "rr02_state": spec["rr02_state"],
            "distinct_source_files": pinfo["distinct_source_files"],
            "location_struct_count": pinfo["location_struct_count"],
            "unique_file_line_col_count": pinfo["unique_file_line_col_count"],
            "location_fdes_total": len(fdes),
            "location_fdes_matched": len(matched_starts),
            "location_fdes_raw_equal": len(raw_starts),
            "location_fdes_relocation_qualified": len(reloc_starts),
            "location_fdes_bytes_total": f_bytes,
            "location_fdes_bytes_matched": m_bytes,
            "line_shift_summary": painfo["line_shift_summary"],
            "recovered_patch_summary": painfo["recovered_patch_summary"],
            "location_fdes_bytes_unmatched": f_bytes - m_bytes,
            "unmatched_location_fdes_count": len(unmatched_starts),
            "unmatched_location_fdes": unmatched_list,
        })

    open_forks = [f["fork"] for f in forks_out if not f["source_reconstructed"]]
    return {
        "schema_version": 1,
        "issue": "#3929",
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": TARGET_SHA256,
        },
        "registry_basis": {
            "loader": "tools/byte_progress.load_registry (index inline windows + listed shards)",
            "windows_loaded": len(registry),
            "match_rule": "every byte of the Location-referencing FDE [fde_start, fde_end) is covered by node115 registry windows",
        },
        "provenance_zforks": provenance_forks,
        "summary": {
            "total_zforks": len(forks_out),
            "permissive_upstream_licenses": sum(1 for f in forks_out if f["permissive_license"]),
            "non_permissive_upstream_licenses": sum(1 for f in forks_out if not f["permissive_license"]),
            "reconstructed_forks_count": reconstructed_count,
            "open_forks_count": len(open_forks),
            "open_forks": open_forks,
            "location_fdes_total": tot_fdes,
            "location_fdes_matched": tot_matched,
            "location_fdes_raw_equal": tot_raw,
            "location_fdes_relocation_qualified": tot_reloc,
            "location_fdes_bytes_total": tot_bytes,
            "location_fdes_bytes_matched": tot_matched_bytes,
            "rr02_status": "open" if (open_forks or tot_matched < tot_fdes) else "closed",
            "rr05_fork_license_compliance": "permissive_8_of_8",
        },
        "forks": forks_out,
    }


def assert_invariants(doc: dict, repo_root: pathlib.Path | None = None) -> None:
    if doc["target"]["sha256"] != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    prov_set = set(doc["provenance_zforks"])
    fork_names = [f["fork"] for f in doc["forks"]]
    if len(fork_names) != 8 or set(fork_names) != prov_set:
        raise ValueError(f"z_forks mismatch: {fork_names} vs {sorted(prov_set)}")
    for f in doc["forks"]:
        if not f["permissive_license"] or f["upstream_spdx"] not in PERMISSIVE_LICENSES:
            raise ValueError(f"non-permissive upstream license for {f['fork']}: {f['upstream_spdx']}")
        if f["location_fdes_matched"] > f["location_fdes_total"]:
            raise ValueError(f"matched > total FDEs for {f['fork']}")
        if f["location_fdes_total"] - f["location_fdes_matched"] != f["unmatched_location_fdes_count"]:
            raise ValueError(f"unmatched FDE count mismatch for {f['fork']}")
        if len(f["unmatched_location_fdes"]) != f["unmatched_location_fdes_count"]:
            raise ValueError(f"unmatched FDE list length mismatch for {f['fork']}")
        for u in f["unmatched_location_fdes"]:
            s, e = int(u["fde_start"], 16), int(u["fde_end"], 16)
            if e <= s or e - s != u["size"] or not 0 <= u["covered_bytes"] < u["size"]:
                raise ValueError(f"invalid unmatched FDE span in {f['fork']}: {u}")
        if sum(u["size"] for u in f["unmatched_location_fdes"]) != f["location_fdes_bytes_unmatched"]:
            raise ValueError(f"unmatched FDE byte sum mismatch for {f['fork']}")
        if f["location_fdes_bytes_matched"] + f["location_fdes_bytes_unmatched"] != f["location_fdes_bytes_total"]:
            raise ValueError(f"matched + unmatched bytes != total for {f['fork']}")
        if (f["rr02_state"] == "reconstructed_fdes_open") != (f["unmatched_location_fdes_count"] > 0):
            raise ValueError(f"rr02_state {f['rr02_state']} contradicts the open FDE count of {f['fork']}")
        if f["source_reconstructed"]:
            lc = f.get("local_crate")
            if not lc or lc.get("license") not in PERMISSIVE_LICENSES or lc.get("external_lock_sources"):
                raise ValueError(f"invalid local_crate for reconstructed fork {f['fork']}")
            if repo_root is not None and not (repo_root / lc["path"] / "Cargo.toml").is_file():
                raise ValueError(f"missing reconstructed crate path: {lc['path']}")
    s = doc["summary"]
    if s["non_permissive_upstream_licenses"] != 0 or s["permissive_upstream_licenses"] != 8:
        raise ValueError("expected 8/8 permissive upstream licenses")
    if (s["open_forks_count"] > 0 or s["location_fdes_matched"] < s["location_fdes_total"]) and s["rr02_status"] != "open":
        raise ValueError("RR-02 cannot be closed while open_forks_count > 0 or unmatched Location-FDEs remain")
    if s["location_fdes_matched"] != sum(f["location_fdes_matched"] for f in doc["forks"]):
        raise ValueError("summary matched FDE sum mismatch")


def assert_monotonic(live: dict, snapshot: dict) -> None:
    live_by = {f["fork"]: f for f in live["forks"]}
    snap_by = {f["fork"]: f for f in snapshot["forks"]}
    if set(live_by) != set(snap_by):
        raise ValueError("fork set changed")
    for name, sf in snap_by.items():
        lf = live_by[name]
        if lf["location_fdes_matched"] < sf["location_fdes_matched"]:
            raise ValueError(
                f"{name} matched Location-FDE count regressed: "
                f"{lf['location_fdes_matched']} < {sf['location_fdes_matched']}"
            )


def run_negative_controls(doc: dict, repo_root: pathlib.Path) -> list[str]:
    caught = []

    def expect_fail(name: str, fn):
        try:
            fn()
        except ValueError:
            caught.append(name)
            return
        raise AssertionError(f"negative control {name} did not fail closed")

    d1 = copy.deepcopy(doc)
    d1["target"]["sha256"] = "0" * 64
    expect_fail("tampered_target_sha256", lambda: assert_invariants(d1))

    d2 = copy.deepcopy(doc)
    d2["forks"] = d2["forks"][:-1]
    expect_fail("missing_zfork_from_provenance", lambda: assert_invariants(d2))

    d3 = copy.deepcopy(doc)
    d3["forks"][1]["upstream_spdx"] = "GPL-3.0-only"
    d3["forks"][1]["permissive_license"] = False
    expect_fail("non_permissive_upstream_license", lambda: assert_invariants(d3))

    d4 = copy.deepcopy(doc)
    d4["forks"][0]["local_crate"]["path"] = "src/nonexistent-fork-crate"
    expect_fail("reconstructed_fork_missing_crate", lambda: assert_invariants(d4, repo_root))

    d5 = copy.deepcopy(doc)
    d5["summary"]["rr02_status"] = "closed"
    expect_fail("premature_rr02_closure_claim", lambda: assert_invariants(d5))

    d6 = copy.deepcopy(doc)
    d6["forks"][0]["location_fdes_matched"] -= 1
    expect_fail("regressed_matched_fde_count", lambda: assert_monotonic(d6, doc))

    d7 = copy.deepcopy(doc)
    d7["forks"][1]["unmatched_location_fdes"][0]["size"] = 0
    expect_fail("invalid_unmatched_fde_span", lambda: assert_invariants(d7))

    # Coverage rule on the bincode-fork FDE 0x24e8860..0x24e8a78 (536 B): a window one
    # byte short must leave it uncompared; exact and split windows must cover it.
    fs, fe = 0x24E8860, 0x24E8A78
    require_full_cover([(fs, fe)], fs, fe)
    require_full_cover([(fs, fs + 0x100), (fs + 0x100, fe)], fs, fe)
    expect_fail("truncated_window_not_full_match", lambda: require_full_cover([(fs, fe - 1)], fs, fe))

    d9 = copy.deepcopy(doc)
    d9["forks"][1]["unmatched_location_fdes"] = d9["forks"][1]["unmatched_location_fdes"][1:]
    expect_fail("dropped_unmatched_fde", lambda: assert_invariants(d9))

    # 10. A fork state that no longer agrees with its open FDE count
    d10 = copy.deepcopy(doc)
    d10["forks"][1]["rr02_state"] = "reconstructed_and_verified"
    expect_fail("stale_fork_state", lambda: assert_invariants(d10))

    return sorted(caught)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    live = build_audit(ROOT)
    assert_invariants(live, ROOT)
    out_path = HERE / "zforks_audit.json"
    if args.write:
        out_path.write_text(json.dumps(live, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    elif out_path.is_file():
        snap = load_json(out_path)
        assert_invariants(snap, ROOT)
        assert_monotonic(live, snap)

    s = live["summary"]
    print(
        f"Verified z_forks audit: {s['total_zforks']}/8 forks, "
        f"{s['permissive_upstream_licenses']}/8 permissive upstream licenses, "
        f"{s['reconstructed_forks_count']}/8 reconstructed, "
        f"{s['open_forks_count']}/8 bounded open (rr02_status={s['rr02_status']}), "
        f"{s['location_fdes_matched']}/{s['location_fdes_total']} Location-FDEs matched "
        f"({s['location_fdes_bytes_matched']}/{s['location_fdes_bytes_total']} B, "
        f"{s['location_fdes_raw_equal']} raw-equal, "
        f"{s['location_fdes_relocation_qualified']} relocation-qualified)."
    )
    if args.self_test:
        caught = run_negative_controls(live, ROOT)
        print(f"Negative controls rejected ({len(caught)}/10): {', '.join(caught)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
