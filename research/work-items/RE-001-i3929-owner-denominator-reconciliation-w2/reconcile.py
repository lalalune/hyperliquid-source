#!/usr/bin/env python3
"""Node #115 23-Component Owner & Denominator Reconciliation Audit (Issue #3929, Slice 2).

Reconciles all 135,313 .eh_frame FDEs (82,661,417 bytes) of Linux x86-64 hl-node #115
against the live sharded byte-window registry, research/progress.json, research/components.json,
research/catalogue/byte-coverage.json, and RE-001-node115-function-owners/owners.tsv.gz.

Also quantifies the #11362 sysroot trait-impl ownership fix (core < alloc < std) on live
dependency-tagged windows and audits inventory/denominator citations across all 23 components.
"""
import argparse
import collections
import copy
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_FDE_COUNT = 135_313
EXPECTED_FDE_BYTES = 82_661_417
GATE_NAMES = ("mapped", "built", "behavior", "identity")
SYSROOT_ORDER = {"core": 1, "alloc": 2, "std": 3}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_owners_labels_module(repo_root: Path):
    owners_dir = repo_root / "research/work-items/RE-001-node115-function-owners"
    if str(owners_dir) not in sys.path:
        sys.path.insert(0, str(owners_dir))
    import labels as owners_labels  # noqa: E402
    return owners_labels


def crate_of_sysroot_ordered(path: str, owners_labels) -> str | None:
    """Resolve defining crate of a demangled Rust path with core < alloc < std sysroot ordering.

    Fixes the #11362 labels.py bug where sysroot-on-sysroot impls such as
    <alloc::vec::Vec<T> as core::ops::Drop>::drop were assigned to core instead of alloc.
    Keeps drop_in_place glue in core and non-sysroot impls with their defining crate.
    """
    path = path.strip()
    if re.search(r"(?:^|::)drop_in_place(?:::|$)", path.split("<")[0]):
        return "core"
    if path.startswith("<"):
        a, b, _ = owners_labels.split_as(path)
        a = owners_labels.WRAP.sub("", a)
        left = crate_of_sysroot_ordered(a, owners_labels)
        right = crate_of_sysroot_ordered(b, owners_labels) if b else None
        if left and left not in owners_labels.SYSROOT:
            return left
        if left in SYSROOT_ORDER and right in SYSROOT_ORDER:
            return left if SYSROOT_ORDER[left] >= SYSROOT_ORDER[right] else right
        return right if right else left
    path = owners_labels.WRAP.sub("", path)
    if path.startswith("<"):
        return crate_of_sysroot_ordered(path, owners_labels)
    m = re.match(r"([A-Za-z_]\w*)(?:\[[0-9a-f]+\])?::", path)
    return m[1] if m else None


def build_reconciliation(repo_root: Path) -> dict:
    repo_root = Path(repo_root).resolve()
    artifacts = load_json(repo_root / "provenance/artifacts.json")
    target_row = next((r for r in artifacts["files"] if r["path"] == TARGET_REL), None)
    if target_row is None or target_row["sha256"] != TARGET_SHA256:
        raise ValueError("Target #115 artifact identity mismatch in provenance/artifacts.json")
    target_path = repo_root / TARGET_REL
    if target_path.is_file() and target_path.stat().st_size > (1 << 20):
        live_sha = sha256_file(target_path)
        if live_sha != TARGET_SHA256:
            raise ValueError(f"Live target binary SHA-256 mismatch: {live_sha}")

    if str(repo_root / "tools") not in sys.path:
        sys.path.insert(0, str(repo_root / "tools"))
    from byte_progress import load_registry  # noqa: E402

    owners_labels = _load_owners_labels_module(repo_root)
    components_doc = load_json(repo_root / "research/components.json")
    progress_doc = load_json(repo_root / "research/progress.json")
    coverage_doc = load_json(repo_root / "research/catalogue/byte-coverage.json")
    reg = load_registry(repo_root, "research/byte-windows.json")

    comp_ids = [c["id"] for c in components_doc["components"]]
    node115_all = [w for w in reg["windows"] if w.get("target") == "node115"]
    aligned = [w for w in node115_all if w.get("comparison_mode", "offset-aligned") != "extent-mismatch"]
    mismatches = [w for w in node115_all if w.get("comparison_mode") == "extent-mismatch"]
    by_start = {w["start"]: w for w in aligned}

    mismatch_by_comp = collections.Counter()
    mismatch_by_dep = collections.Counter()
    for w in mismatches:
        if "dependency" in w:
            mismatch_by_dep[w["dependency"]] += 1
        else:
            mismatch_by_comp[w["component"]] += 1

    # Audit #11362 sysroot core < alloc < std fix on live dependency windows
    sysroot_transitions = collections.Counter()
    sysroot_transition_bytes = collections.Counter()
    sysroot_samples = []
    for w in aligned:
        if not w.get("dependency"):
            continue
        old_crate, path = owners_labels.symbol_crate(w["label"])
        if not path or path.startswith("_R"):
            continue
        new_crate = crate_of_sysroot_ordered(path, owners_labels)
        if old_crate != new_crate and old_crate in SYSROOT_ORDER and new_crate in SYSROOT_ORDER:
            key = f"sysroot:{old_crate} -> sysroot:{new_crate}"
            sz = w["end"] - w["start"]
            sysroot_transitions[key] += 1
            sysroot_transition_bytes[key] += sz
            if len(sysroot_samples) < 10:
                sysroot_samples.append({
                    "start_va": f"{w['start']:#x}",
                    "size": sz,
                    "registry_dependency": w["dependency"],
                    "old_owner": f"sysroot:{old_crate}",
                    "new_owner": f"sysroot:{new_crate}",
                    "path": path[:160],
                })

    owners_gz = repo_root / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
    raw_gz = owners_gz.read_bytes()
    if raw_gz.startswith(b"version https://git-lfs"):
        raise ValueError("owners.tsv.gz is a Git LFS pointer; run git lfs pull")
    owners_rows = list(csv.DictReader(io.StringIO(gzip.decompress(raw_gz).decode("utf-8")), delimiter="\t"))

    total_fdes = len(owners_rows)
    total_fde_bytes = sum(int(r["size"]) for r in owners_rows)

    global_by_class = collections.defaultdict(
        lambda: {
            "fdes": 0,
            "bytes": 0,
            "covered_live": 0,
            "covered_live_bytes": 0,
            "open_live": 0,
            "open_live_bytes": 0,
            "newly_covered_since_e78dd1f76b": 0,
        }
    )
    comp_owner_stats = {
        cid: {
            "proved_total": 0,
            "proved_bytes": 0,
            "proved_covered": 0,
            "proved_open": 0,
            "proved_open_bytes": 0,
            "lead_total": 0,
            "lead_bytes": 0,
            "lead_covered": 0,
            "lead_open": 0,
            "lead_open_bytes": 0,
        }
        for cid in comp_ids
    }
    bucket_totals = collections.defaultdict(
        lambda: {"fdes": 0, "bytes": 0, "covered_live": 0, "open_live": 0, "open_live_bytes": 0}
    )

    for r in owners_rows:
        va = int(r["start_va"], 16)
        sz = int(r["size"])
        cls = r["class"]
        owner = r["owner"]
        is_cov = va in by_start
        was_cov = r["compared"] != "0"

        g = global_by_class[cls]
        g["fdes"] += 1
        g["bytes"] += sz
        if is_cov:
            g["covered_live"] += 1
            g["covered_live_bytes"] += sz
            if not was_cov:
                g["newly_covered_since_e78dd1f76b"] += 1
        else:
            g["open_live"] += 1
            g["open_live_bytes"] += sz

        if owner.startswith("component:"):
            bucket = "first_party_components"
            cid = owner.split(":", 1)[1]
            if cid in comp_owner_stats:
                cs = comp_owner_stats[cid]
                if cls == "proved":
                    cs["proved_total"] += 1
                    cs["proved_bytes"] += sz
                    if is_cov:
                        cs["proved_covered"] += 1
                    else:
                        cs["proved_open"] += 1
                        cs["proved_open_bytes"] += sz
                else:
                    cs["lead_total"] += 1
                    cs["lead_bytes"] += sz
                    if is_cov:
                        cs["lead_covered"] += 1
                    else:
                        cs["lead_open"] += 1
                        cs["lead_open_bytes"] += sz
        elif owner.startswith("crate:"):
            bucket = "vendored_crates"
        elif owner.startswith("sysroot:"):
            bucket = "rust_sysroot"
        elif owner.startswith("native:"):
            bucket = "native_libraries"
        else:
            bucket = "unknown"

        b = bucket_totals[bucket]
        b["fdes"] += 1
        b["bytes"] += sz
        if is_cov:
            b["covered_live"] += 1
        else:
            b["open_live"] += 1
            b["open_live_bytes"] += sz

    wi_root = repo_root / "research/work-items"
    per_component = []
    declared_denominators = 0
    null_denominators = 0
    invalid_identity_gates = []

    for cid in comp_ids:
        prow = progress_doc["components"][cid]
        crow = coverage_doc["components"].get(cid, {})
        os_row = comp_owner_stats[cid]
        gates = prow["gates"]
        denom = prow["total_function_windows"]
        if denom is None:
            null_denominators += 1
            if gates.get("identity"):
                invalid_identity_gates.append(cid)
        else:
            declared_denominators += 1

        evs = set(prow.get("evidence", []))
        inv_dirs = sorted(
            p.name
            for p in wi_root.iterdir()
            if p.is_dir()
            and re.search(rf"-{re.escape(cid)}-(?:mapped|owned|function|ownership)-inventory$", p.name)
        )
        denom_dirs = sorted(
            p.name
            for p in wi_root.iterdir()
            if p.is_dir() and re.search(rf"-{re.escape(cid)}-denominator$", p.name)
        )
        all_inv = sorted(set(inv_dirs) | set(denom_dirs))
        uncited_inv = [d for d in all_inv if f"research/work-items/{d}/README.md" not in evs]

        prog_sum = prow["raw_equal_bodies"] + prow["normalized_only_bodies"]
        live_wins = crow.get("windows", 0)
        live_raw_wins = crow.get("raw_equal_windows", 0)
        live_reloc_wins = crow.get("relocation_qualified_windows", 0)
        live_bytes = crow.get("bytes", 0)
        live_raw_bytes = crow.get("raw_equal_bytes", 0)

        if denom is not None:
            denom_status = "declared"
        elif any(
            tok in d
            for d in all_inv
            for tok in ("function-inventory", "owned-inventory", "denominator", "ownership-inventory")
        ):
            denom_status = "narrowed_inventory_only"
        else:
            denom_status = "open_null"

        per_component.append({
            "component": cid,
            "passed_gates": sum(1 for g in GATE_NAMES if gates.get(g)),
            "identity_gate": bool(gates.get("identity")),
            "progress_raw_equal_bodies": prow["raw_equal_bodies"],
            "progress_normalized_only_bodies": prow["normalized_only_bodies"],
            "progress_total_function_windows": denom,
            "denominator_status": denom_status,
            "live_fp_windows": live_wins,
            "live_fp_raw_equal_windows": live_raw_wins,
            "live_fp_reloc_qualified_windows": live_reloc_wins,
            "live_fp_bytes": live_bytes,
            "live_fp_raw_equal_bytes": live_raw_bytes,
            "live_extent_mismatches": mismatch_by_comp.get(cid, 0),
            "progress_vs_live_window_delta": live_wins - prog_sum,
            "owners_proved_total": os_row["proved_total"],
            "owners_proved_covered": os_row["proved_covered"],
            "owners_proved_open": os_row["proved_open"],
            "owners_proved_open_bytes": os_row["proved_open_bytes"],
            "owners_lead_total": os_row["lead_total"],
            "owners_lead_covered": os_row["lead_covered"],
            "owners_lead_open": os_row["lead_open"],
            "owners_lead_open_bytes": os_row["lead_open_bytes"],
            "inventory_packets_on_disk": all_inv,
            "uncited_inventory_packets": uncited_inv,
        })

    total_covered_fdes = sum(v["covered_live"] for v in global_by_class.values())
    total_open_fdes = sum(v["open_live"] for v in global_by_class.values())
    total_open_bytes = sum(v["open_live_bytes"] for v in global_by_class.values())
    total_newly_covered = sum(v["newly_covered_since_e78dd1f76b"] for v in global_by_class.values())

    return {
        "schema_version": 1,
        "issue": 3929,
        "related_issues": [11362],
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": target_row["size"],
        },
        "fde_global_partition": {
            "total_fdes": total_fdes,
            "total_fde_bytes": total_fde_bytes,
            "covered_live_fdes": total_covered_fdes,
            "open_live_fdes": total_open_fdes,
            "open_live_bytes": total_open_bytes,
            "newly_covered_since_e78dd1f76b": total_newly_covered,
            "by_owner_class": dict(global_by_class),
            "by_owner_bucket": dict(bucket_totals),
        },
        "sysroot_ordering_fix_i11362": {
            "rule": "core < alloc < std for sysroot-on-sysroot trait impls; drop_in_place stays core",
            "affected_windows": sum(sysroot_transitions.values()),
            "affected_bytes": sum(sysroot_transition_bytes.values()),
            "transitions": dict(sysroot_transitions),
            "transition_bytes": dict(sysroot_transition_bytes),
            "samples": sysroot_samples,
        },
        "extent_mismatches_summary": {
            "total": len(mismatches),
            "first_party_total": sum(mismatch_by_comp.values()),
            "dependency_total": sum(mismatch_by_dep.values()),
            "by_component": dict(sorted(mismatch_by_comp.items())),
            "by_dependency": dict(sorted(mismatch_by_dep.items())),
        },
        "denominator_summary": {
            "components_count": len(comp_ids),
            "declared_total_function_windows_count": declared_denominators,
            "null_total_function_windows_count": null_denominators,
            "invalid_identity_gates_without_denominator": invalid_identity_gates,
        },
        "per_component": per_component,
    }


def assert_invariants(doc: dict, owners_labels) -> None:
    if doc["target"]["sha256"] != TARGET_SHA256:
        raise ValueError("Target #115 SHA-256 mismatch")
    fp = doc["fde_global_partition"]
    if fp["total_fdes"] != EXPECTED_FDE_COUNT:
        raise ValueError(f"Expected {EXPECTED_FDE_COUNT} FDEs, got {fp['total_fdes']}")
    if fp["total_fde_bytes"] != EXPECTED_FDE_BYTES:
        raise ValueError(f"Expected {EXPECTED_FDE_BYTES} FDE bytes, got {fp['total_fde_bytes']}")
    if fp["covered_live_fdes"] + fp["open_live_fdes"] != EXPECTED_FDE_COUNT:
        raise ValueError("Covered + open FDEs do not conserve total FDE count")
    bucket_sum = sum(v["fdes"] for v in fp["by_owner_bucket"].values())
    if bucket_sum != EXPECTED_FDE_COUNT:
        raise ValueError(f"Owner bucket FDE sum {bucket_sum} != {EXPECTED_FDE_COUNT}")
    ds = doc["denominator_summary"]
    if ds["components_count"] != 23 or len(doc["per_component"]) != 23:
        raise ValueError("Expected exactly 23 components")
    if ds["declared_total_function_windows_count"] + ds["null_total_function_windows_count"] != 23:
        raise ValueError("Declared + null denominator counts do not sum to 23")
    if ds["invalid_identity_gates_without_denominator"]:
        raise ValueError(
            f"identity=true without denominator: {ds['invalid_identity_gates_without_denominator']}"
        )
    for row in doc["per_component"]:
        tot = row["progress_total_function_windows"]
        if tot is not None:
            body_sum = row["progress_raw_equal_bodies"] + row["progress_normalized_only_bodies"]
            if body_sum > tot:
                raise ValueError(
                    f"{row['component']}: progress bodies {body_sum} exceed total_function_windows {tot}"
                )
    alloc_drop = "<alloc::vec::Vec<u8> as core::ops::Drop>::drop"
    if crate_of_sysroot_ordered(alloc_drop, owners_labels) != "alloc":
        raise ValueError("Sysroot ordering regression: Vec::drop did not resolve to alloc")
    std_fmt = "<std::io::error::Error as core::fmt::Display>::fmt"
    if crate_of_sysroot_ordered(std_fmt, owners_labels) != "std":
        raise ValueError("Sysroot ordering regression: io::Error::fmt did not resolve to std")
    drop_glue = "core::ptr::drop_in_place<alloc::vec::Vec<u8>>"
    if crate_of_sysroot_ordered(drop_glue, owners_labels) != "core":
        raise ValueError("Sysroot ordering regression: drop_in_place did not stay in core")


def run_negative_controls(doc: dict, owners_labels) -> dict:
    controls = {}

    def expect_fail(name, fn):
        try:
            fn()
        except ValueError as err:
            controls[name] = str(err)
            return
        raise AssertionError(f"Negative control unexpectedly passed: {name}")

    def mutate(fn):
        m = copy.deepcopy(doc)
        fn(m)
        assert_invariants(m, owners_labels)

    expect_fail("wrong_target_sha256", lambda: mutate(lambda d: d["target"].__setitem__("sha256", "0" * 64)))
    expect_fail(
        "fde_sum_mismatch",
        lambda: mutate(
            lambda d: d["fde_global_partition"].__setitem__(
                "open_live_fdes", d["fde_global_partition"]["open_live_fdes"] + 1
            )
        ),
    )
    expect_fail("missing_component", lambda: mutate(lambda d: d["per_component"].pop()))
    expect_fail(
        "identity_without_denominator",
        lambda: mutate(
            lambda d: d["denominator_summary"]["invalid_identity_gates_without_denominator"].append(
                "foundation"
            )
        ),
    )
    expect_fail(
        "progress_bodies_exceed_denominator",
        lambda: mutate(
            lambda d: next(
                r for r in d["per_component"] if r["progress_total_function_windows"] is not None
            ).__setitem__("progress_raw_equal_bodies", 999_999)
        ),
    )

    def check_inverted_sysroot_rejected():
        # Negative control: verify an inverted/buggy rule assigning alloc::Vec Drop -> core is rejected
        alloc_drop = "<alloc::vec::Vec<u8> as core::ops::Drop>::drop"
        wrong = "core"
        if crate_of_sysroot_ordered(alloc_drop, owners_labels) != wrong:
            raise ValueError(f"inverted sysroot rule {wrong!r} rejected; expected 'alloc'")

    expect_fail("inverted_sysroot_ordering_rejected", check_inverted_sysroot_rejected)
    return controls


def write_tsv(per_component: list[dict], path: Path) -> None:
    cols = [
        "component",
        "passed_gates",
        "identity_gate",
        "denominator_status",
        "progress_total_function_windows",
        "progress_raw_equal_bodies",
        "progress_normalized_only_bodies",
        "live_fp_windows",
        "live_fp_raw_equal_windows",
        "live_fp_bytes",
        "live_extent_mismatches",
        "progress_vs_live_window_delta",
        "owners_proved_total",
        "owners_proved_open",
        "owners_proved_open_bytes",
        "owners_lead_total",
        "owners_lead_open",
        "owners_lead_open_bytes",
        "uncited_inventory_count",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter="\t", lineterminator="\n")
    writer.writerow(cols)
    for r in per_component:
        writer.writerow([
            r["component"],
            r["passed_gates"],
            str(r["identity_gate"]).lower(),
            r["denominator_status"],
            "" if r["progress_total_function_windows"] is None else r["progress_total_function_windows"],
            r["progress_raw_equal_bodies"],
            r["progress_normalized_only_bodies"],
            r["live_fp_windows"],
            r["live_fp_raw_equal_windows"],
            r["live_fp_bytes"],
            r["live_extent_mismatches"],
            r["progress_vs_live_window_delta"],
            r["owners_proved_total"],
            r["owners_proved_open"],
            r["owners_proved_open_bytes"],
            r["owners_lead_total"],
            r["owners_lead_open"],
            r["owners_lead_open_bytes"],
            len(r["uncited_inventory_packets"]),
        ])
    path.write_text(buf.getvalue(), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true", help="Write reconciliation.json and per-component.tsv")
    parser.add_argument("--verify", action="store_true", help="Verify live reconciliation and baseline invariants")
    parser.add_argument("--self-test", action="store_true", help="Verify + run 6 negative corruption controls")
    args = parser.parse_args()

    owners_labels = _load_owners_labels_module(ROOT)
    live = build_reconciliation(ROOT)
    assert_invariants(live, owners_labels)

    json_path = HERE / "reconciliation.json"
    tsv_path = HERE / "per-component.tsv"

    if args.generate:
        json_path.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
        write_tsv(live["per_component"], tsv_path)
        fp = live["fde_global_partition"]
        sr = live["sysroot_ordering_fix_i11362"]
        ds = live["denominator_summary"]
        print(
            f"Wrote {json_path.name} and {tsv_path.name}: "
            f"{fp['covered_live_fdes']}/{fp['total_fdes']} FDEs covered (+{fp['newly_covered_since_e78dd1f76b']} since e78dd1f76b), "
            f"{fp['open_live_fdes']} open ({fp['open_live_bytes']:,} B), "
            f"sysroot fix {sr['affected_windows']} windows ({sr['affected_bytes']:,} B), "
            f"denominators declared {ds['declared_total_function_windows_count']}/23."
        )
        return 0

    if args.verify or args.self_test:
        committed = load_json(json_path)
        assert_invariants(committed, owners_labels)
        fp = live["fde_global_partition"]
        ds = live["denominator_summary"]
        print(
            f"Verified reconciliation: {fp['covered_live_fdes']}/{fp['total_fdes']} FDEs covered, "
            f"{fp['open_live_fdes']} open ({fp['open_live_bytes']:,} B), "
            f"denominators declared {ds['declared_total_function_windows_count']}/23, "
            f"sysroot core<alloc<std fix {live['sysroot_ordering_fix_i11362']['affected_windows']} windows."
        )
        if args.self_test:
            controls = run_negative_controls(live, owners_labels)
            print(f"Negative controls rejected ({len(controls)}/6): {', '.join(sorted(controls))}")
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, AssertionError) as exc:
        print(f"reconcile: {exc}", file=sys.stderr)
        raise SystemExit(1)
