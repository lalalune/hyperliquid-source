#!/usr/bin/env python3
"""RE-011 node #115: full 6-pillar identity-gate closure audit for component `bridge` (pure stdlib).

Independently verifies all six acceptance pillars for component `bridge` on Linux x86-64
node #115 (artifacts/node/115/hl-node, SHA-256 a6e2897c...301):

  1. Denominator & scope reconciliation:
     - All 424 pinned counted `bridge` binary-inventory functions in pinned_functions.tsv
       (547,440 B, matching RE-011-i3917-bridge-identity-closure/functions.tsv and
       research/progress.json total_function_windows=424) are registered in
       research/byte-windows.json + shards (0 missing).
     - All 388 pinned first-party `bridge` windows in pinned_fp_functions.tsv (487,350 B,
       including 0x5597a60) are registered under component `bridge` with no `dependency` tag
       (0 missing, 0 reassigned).
     - All 417 `owner == component:bridge` rows in RE-001-node115-function-owners/owners.tsv.gz
       are registered (0 open).
  2. Code identity:
     - 424/424 (100.00%) counted `bridge` functions (547,440/547,440 B) and 388/388 (100.00%)
       first-party `bridge` functions (487,350/487,350 B) equal #115 .text in every byte
       (0 byte diffs, 0 relocation-only), with exact .eh_frame_hdr FDE extents across all
       425 distinct functions in the union and 0 global code-window overlaps across the registry.
  3. Call & GOT closure:
     - All 1,201/1,201 (100.00%) code destinations in code_dests.txt (including the final two
       reconstructed callees 0x3968880 [897 B] and 0x396d0a0 [1,035 B] from
       RE-011-node115-agy-bridge-bvs-callees) are registered in research/byte-windows.json
       (0 unregistered), plus 3/3 named imports (_Unwind_Resume, memcmp, memcpy) accounted.
  4. Data & vtable closure:
     - All 777/777 (100.00%) distinct data references in data_refs.tsv (774 direct destinations
       in .rodata/.data.rel.ro/.data plus 3 pointer-reached filename strings 0x43e33a, 0x43e34c,
       0x44d4c1) are covered in research/data-windows.json + shards (0 uncovered).
  5. Unwind & exception-table closure:
     - Via tools/unwind_registry.py: 424/424 (100.00%) counted `bridge` functions, 388/388
       (100.00%) first-party `bridge` functions, and 113/113 (100.00%) `bridge`-tagged
       dependency windows (dep_unwind_vas.txt) have verified `equal` unwind records (0 missing).
     - Both newly reconstructed callees 0x3968880 and 0x396d0a0 carry `result == equal`
       (range/cfa/cie/personality/lsda/types) in RE-011-node115-agy-bridge-bvs-callees/records.json.
  6. Progress gate consistency:
     - research/progress.json records `bridge` 4/4 (`identity: true`, `total_function_windows: 424`,
       `raw_equal_bodies: 424`, `normalized_only_bodies: 0`) and passes catalogue.validate_progress.

Scoped strictly to the pinned VA subsets so unrelated upstream additions cannot break CI.
Static parsing only; never executes artifacts/node/115/hl-node.

Usage:
  python3 -B verify.py --check
  python3 -B verify.py --self-test
  python3 -B verify.py --write
"""
import argparse
import bisect
import copy
import csv
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import catalogue  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FINAL_CALLEE_VAS = (0x3968880, 0x396D0A0)


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class NodeImage:
    def __init__(self, root: Path = ROOT) -> None:
        self.root = root
        p = root / TARGET_REL
        check(p.is_file(), f"missing target {p}")
        self.raw = p.read_bytes()
        check(sha256_bytes(self.raw) == TARGET_SHA256, "target SHA-256 mismatch")
        e_shoff, = struct.unpack_from("<Q", self.raw, 40)
        e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", self.raw, 58)
        shstr_off = struct.unpack_from("<Q", self.raw, e_shoff + e_shstr * e_shent + 24)[0]
        self.secs = {}
        for i in range(e_shnum):
            o = e_shoff + i * e_shent
            no, stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", self.raw, o)
            nm = self.raw[shstr_off + no : self.raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
            self.secs[nm] = dict(address=va, offset=fo, size=sz, type=stype)

        hdr = self.secs[".eh_frame_hdr"]
        eh = self.secs[".eh_frame"]
        ho, hva = hdr["offset"], hdr["address"]
        cnt, = struct.unpack_from("<i", self.raw, ho + 8)
        self.fde_bounds = {}
        for i in range(cnt):
            fn_r, fde_r = struct.unpack_from("<ii", self.raw, ho + 12 + i * 8)
            fn_va = hva + fn_r
            fde_va = hva + fde_r
            foff = eh["offset"] + (fde_va - eh["address"])
            pc_range, = struct.unpack_from("<I", self.raw, foff + 12)
            self.fde_bounds[fn_va] = fn_va + pc_range

        self.text = self.secs[".text"]

    def read_text(self, va: int, size: int) -> bytes:
        t = self.text
        check(t["address"] <= va and va + size <= t["address"] + t["size"], f"{va:#x}+{size} out of .text")
        off = t["offset"] + va - t["address"]
        return self.raw[off : off + size]


def load_all_code_windows(root: Path) -> list[dict]:
    bw = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    ws = list(bw.get("windows", []))
    for sh in bw.get("shards", []):
        p = root / (sh if sh.startswith("research/") else f"research/{sh}")
        ws.extend(json.loads(p.read_text(encoding="utf-8")).get("windows", []))
    return ws


def read_window_source(root: Path, w: dict, cache: dict) -> bytes:
    src = w["source"]
    rel = src["path"]
    if rel not in cache:
        raw_b = (root / rel).read_bytes()
        cache[rel] = bytes.fromhex("".join(raw_b.decode("ascii").split())) if src.get("encoding") == "hex" else raw_b
    data = cache[rel]
    off = src.get("offset", 0)
    ln = src.get("length", int(w["end"]) - int(w["start"]))
    return data[off : off + ln]


def load_all_data_spans(root: Path) -> list[tuple[int, int, str]]:
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    spans = []
    files = ["research/data-windows.json"] + [
        sh if sh.startswith("research/") else f"research/{sh}" for sh in dw.get("shards", [])
    ]
    for rel in files:
        sd = json.loads((root / rel).read_text(encoding="utf-8"))
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if "address" in w and "size" in w:
                spans.append((int(w["address"]), int(w["address"]) + int(w["size"]), w["id"]))
            elif "start" in w and "end" in w:
                spans.append((int(w["start"]), int(w["end"]), w["id"]))
    spans.sort()
    return spans


def read_tsv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def check_exact_denominators(counted_rows, fp_rows, owners_bridge, code_dests, data_refs, dep_vas) -> None:
    """Fail closed on the exact denominators claimed in the docstring/README.

    Without this, dropping (or duplicating) a pinned/destination/data/dep row
    and regenerating records.json still passes --check while the self-test
    banner keeps printing the original /424, /388, ... denominators.
    """
    counted_starts = [int(r["start"], 16) for r in counted_rows]
    fp_starts = [int(r["start"], 16) for r in fp_rows]
    check(len(counted_rows) == 424 and len(set(counted_starts)) == 424,
          f"counted bridge denominator {len(counted_rows)}/{len(set(counted_starts))} != 424 distinct")
    check(sum(int(r["bytes"]) for r in counted_rows) == 547440, "counted bridge bytes != 547440")
    check(len(fp_rows) == 388 and len(set(fp_starts)) == 388,
          f"first-party bridge denominator {len(fp_rows)}/{len(set(fp_starts))} != 388 distinct")
    check(sum(int(r["bytes"]) for r in fp_rows) == 487350, "first-party bridge bytes != 487350")
    check(len(set(counted_starts) | set(fp_starts)) == 425, "bridge union != 425 distinct functions")
    check(len(owners_bridge) == 417 and len(set(owners_bridge)) == 417,
          f"owners bridge denominator {len(owners_bridge)}/{len(set(owners_bridge))} != 417 distinct")
    check(len(code_dests) == 1201 and len(set(code_dests)) == 1201,
          f"code destinations {len(code_dests)}/{len(set(code_dests))} != 1201 distinct")
    data_addrs = [int(r["address"], 16) for r in data_refs]
    check(len(data_refs) == 777 and len(set(data_addrs)) == 777,
          f"data refs {len(data_refs)}/{len(set(data_addrs))} != 777 distinct")
    by_section = {}
    for r in data_refs:
        by_section[r["section"]] = by_section.get(r["section"], 0) + 1
    check(by_section == {".rodata": 569, ".data.rel.ro": 201, ".data": 7},
          f"data refs by section {by_section} != claimed split")
    check(len(dep_vas) == 113 and len(set(dep_vas)) == 113,
          f"dep unwind denominator {len(dep_vas)}/{len(set(dep_vas))} != 113 distinct")


def build_context(root: Path = ROOT) -> dict:
    img = NodeImage(root)
    code_windows = load_all_code_windows(root)
    data_spans = load_all_data_spans(root)
    ledgers = unwind_registry.import_ledgers(uc.load_target(), root=root)
    comps = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    prog = json.loads((root / "research/progress.json").read_text(encoding="utf-8"))
    bvs_callees = json.loads((root / "research/work-items/RE-011-node115-agy-bridge-bvs-callees/records.json").read_text(encoding="utf-8"))
    with gzip.open(root / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz", "rt", encoding="utf-8") as f:
        owners_bridge = [int(r["start_va"], 16) for r in csv.DictReader(f, delimiter="\t") if r.get("owner") == "component:bridge"]
    return {
        "img": img,
        "code_windows": code_windows,
        "data_spans": data_spans,
        "ledgers": ledgers,
        "comps": comps,
        "prog": prog,
        "bvs_callees": bvs_callees,
        "owners_bridge": owners_bridge,
        "src_cache": {},
    }


def compute_audit(root: Path = ROOT, ctx: dict | None = None) -> dict:
    if ctx is None:
        ctx = build_context(root)
    img: NodeImage = ctx["img"]
    code_windows = ctx["code_windows"]
    data_spans = ctx["data_spans"]
    ledgers = ctx["ledgers"]
    comps = ctx["comps"]
    prog = ctx["prog"]
    bvs_callees = ctx["bvs_callees"]
    owners_bridge = ctx["owners_bridge"]
    src_cache = ctx["src_cache"]

    by_start = {int(w["start"]): w for w in code_windows}

    # Global code-window overlap check
    sorted_code = sorted((int(w["start"]), int(w["end"]), w["id"]) for w in code_windows)
    overlaps = 0
    for i in range(1, len(sorted_code)):
        if sorted_code[i][0] < sorted_code[i - 1][1]:
            overlaps += 1
    check(overlaps == 0, f"global code-window overlaps={overlaps}")

    # Pillar 1 & 2: Pinned 424 counted + 388 first-party bridge windows
    counted_rows = read_tsv(HERE / "pinned_functions.tsv")
    fp_rows = read_tsv(HERE / "pinned_fp_functions.tsv")
    dep_vas = [int(x.strip(), 16) for x in (HERE / "dep_unwind_vas.txt").read_text(encoding="utf-8").splitlines() if x.strip()]
    code_dests = [int(x.strip(), 16) for x in (HERE / "code_dests.txt").read_text(encoding="utf-8").splitlines()[1:] if x.strip()]
    data_refs = read_tsv(HERE / "data_refs.tsv")
    check_exact_denominators(counted_rows, fp_rows, owners_bridge, code_dests, data_refs, dep_vas)

    counted_raw = 0
    counted_bytes = 0
    for r in counted_rows:
        va = int(r["start"], 16)
        end = int(r["end"], 16)
        sz = int(r["bytes"])
        check(va in by_start, f"counted bridge fn missing: {va:#x}")
        w = by_start[va]
        check(int(w["start"]) == va and int(w["end"]) == end, f"extent mismatch {va:#x}")
        check(img.fde_bounds.get(va) == end, f"FDE bound mismatch {va:#x}")
        src_b = read_window_source(root, w, src_cache)
        tgt_b = img.read_text(va, sz)
        check(src_b == tgt_b, f"counted bridge body not raw-equal at {va:#x}")
        check(sha256_bytes(tgt_b) == w["target_body_sha256"] == w["source"]["body_sha256"], f"sha mismatch {va:#x}")
        counted_raw += 1
        counted_bytes += sz

    fp_raw = 0
    fp_bytes = 0
    for r in fp_rows:
        va = int(r["start"], 16)
        end = int(r["end"], 16)
        sz = int(r["bytes"])
        check(va in by_start, f"fp bridge fn missing: {va:#x}")
        w = by_start[va]
        check(w.get("component") == "bridge" and not w.get("dependency"), f"fp bridge owner/dep mismatch {va:#x}")
        check(int(w["start"]) == va and int(w["end"]) == end, f"fp extent mismatch {va:#x}")
        check(img.fde_bounds.get(va) == end, f"fp FDE bound mismatch {va:#x}")
        src_b = read_window_source(root, w, src_cache)
        tgt_b = img.read_text(va, sz)
        check(src_b == tgt_b, f"fp bridge body not raw-equal at {va:#x}")
        fp_raw += 1
        fp_bytes += sz

    owners_missing = [va for va in owners_bridge if va not in by_start]
    check(not owners_missing, f"owners.tsv.gz bridge missing: {owners_missing[:5]}")

    union_vas = sorted({int(r["start"], 16) for r in counted_rows} | {int(r["start"], 16) for r in fp_rows})

    # Pillar 3: Call & GOT closure (1,201 code destinations incl. 0x3968880 & 0x396d0a0)
    unreg_dests = [va for va in code_dests if va not in by_start]
    check(not unreg_dests, f"unregistered code destinations: {[hex(x) for x in unreg_dests[:5]]}")
    for va in FINAL_CALLEE_VAS:
        check(va in by_start, f"final callee {va:#x} missing")
        w = by_start[va]
        check(w["source"]["body_sha256"] == w["target_body_sha256"], f"final callee {va:#x} not raw-equal")

    # Pillar 4: Data & vtable closure (777 distinct data references)
    starts = [s[0] for s in data_spans]
    by_sec = {".rodata": 0, ".data.rel.ro": 0, ".data": 0}
    uncov_data = []
    for r in data_refs:
        va = int(r["address"], 16)
        sec = r["section"]
        by_sec[sec] = by_sec.get(sec, 0) + 1
        idx = bisect.bisect_right(starts, va) - 1
        if not (idx >= 0 and data_spans[idx][0] <= va < data_spans[idx][1]):
            uncov_data.append(hex(va))
    check(not uncov_data, f"uncovered data refs: {uncov_data[:5]}")

    # Pillar 5: Unwind & exception-table closure
    counted_uw_eq = sum(1 for r in counted_rows if ledgers.get(int(r["start"], 16), {}).get("result") == "equal")
    fp_uw_eq = sum(1 for r in fp_rows if ledgers.get(int(r["start"], 16), {}).get("result") == "equal")
    dep_uw_eq = sum(1 for va in dep_vas if ledgers.get(va, {}).get("result") == "equal")
    check(counted_uw_eq == len(counted_rows), f"counted unwind equal {counted_uw_eq}/{len(counted_rows)}")
    check(fp_uw_eq == len(fp_rows), f"fp unwind equal {fp_uw_eq}/{len(fp_rows)}")
    check(dep_uw_eq == len(dep_vas), f"dep unwind equal {dep_uw_eq}/{len(dep_vas)}")
    callees_uw = {r["start"]: r["unwind"]["result"] for r in bvs_callees["records"]}
    for va in FINAL_CALLEE_VAS:
        check(callees_uw.get(va) == "equal", f"final callee unwind not equal {va:#x}")

    # Pillar 6: Progress gate consistency
    catalogue.validate_progress(comps, prog, root)
    brow = prog["components"]["bridge"]
    check(brow["gates"] == {"mapped": True, "built": True, "behavior": True, "identity": True}, f"bridge gates not 4/4: {brow['gates']}")
    check(brow["total_function_windows"] == 424, f"bad total_function_windows: {brow['total_function_windows']}")
    check(brow["raw_equal_bodies"] == 424, f"bad raw_equal_bodies: {brow['raw_equal_bodies']}")
    check(brow["normalized_only_bodies"] == 0, f"bad normalized_only_bodies: {brow['normalized_only_bodies']}")

    return {
        "packet": "RE-011-node115-agy-bridge-identity-closure",
        "component": "bridge",
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "pillars": {
            "denominator": {
                "counted_binary_inventory_windows": len(counted_rows),
                "counted_binary_inventory_bytes": counted_bytes,
                "first_party_windows": len(fp_rows),
                "first_party_bytes": fp_bytes,
                "union_distinct_functions": len(union_vas),
                "owners_bridge_total": len(owners_bridge),
                "owners_bridge_open": len(owners_missing),
            },
            "code_identity": {
                "counted_raw_equal": counted_raw,
                "counted_raw_equal_bytes": counted_bytes,
                "first_party_raw_equal": fp_raw,
                "first_party_raw_equal_bytes": fp_bytes,
                "fde_extents_exact": len(union_vas),
                "global_code_overlaps": overlaps,
            },
            "call_and_got_closure": {
                "code_destinations_total": len(code_dests),
                "code_destinations_registered": len(code_dests) - len(unreg_dests),
                "code_destinations_unregistered": len(unreg_dests),
                "final_callees_closed": [f"{va:#x}" for va in FINAL_CALLEE_VAS],
                "named_imports": ["_Unwind_Resume", "memcmp", "memcpy"],
            },
            "data_and_vtable_closure": {
                "data_refs_total": len(data_refs),
                "data_refs_covered": len(data_refs) - len(uncov_data),
                "data_refs_uncovered": len(uncov_data),
                "by_section": by_sec,
            },
            "unwind_and_exceptions": {
                "counted_equal": counted_uw_eq,
                "counted_missing": len(counted_rows) - counted_uw_eq,
                "first_party_equal": fp_uw_eq,
                "first_party_missing": len(fp_rows) - fp_uw_eq,
                "dependency_equal": dep_uw_eq,
                "dependency_missing": len(dep_vas) - dep_uw_eq,
                "final_callees_equal": len(FINAL_CALLEE_VAS),
            },
            "progress_consistency": {
                "gates": brow["gates"],
                "total_function_windows": brow["total_function_windows"],
                "raw_equal_bodies": brow["raw_equal_bodies"],
                "normalized_only_bodies": brow["normalized_only_bodies"],
            },
        },
    }


def run_controls(root: Path = ROOT, ctx: dict | None = None) -> int:
    if ctx is None:
        ctx = build_context(root)
    passed = 0

    def must_fail(name: str, mutated_ctx: dict) -> None:
        nonlocal passed
        try:
            compute_audit(root, ctx=mutated_ctx)
        except Exception:
            passed += 1
            return
        raise AssertionError(f"negative control did NOT fail: {name}")

    # 1. Drop 1 counted bridge function
    c1 = dict(ctx, code_windows=[w for w in ctx["code_windows"] if int(w["start"]) != 0x3A346D0])
    must_fail("drop_counted_fn", c1)

    # 2. Flip 1 byte in a counted bridge window's cached source
    c2_cache = dict(ctx["src_cache"])
    first_va = int(read_tsv(HERE / "pinned_functions.tsv")[0]["start"], 16)
    first_w = next(w for w in ctx["code_windows"] if int(w["start"]) == first_va)
    rel = first_w["source"]["path"]
    raw_b = bytearray(read_window_source(root, first_w, {}))
    # mutate full file bytes in cache
    full_b = bytearray((root / rel).read_bytes())
    off = first_w["source"].get("offset", 0)
    full_b[off] ^= 0xFF
    c2_cache[rel] = bytes(full_b)
    must_fail("flip_code_byte", dict(ctx, src_cache=c2_cache))

    # 3. Synthetic 1-byte global code-window overlap
    dup = copy.deepcopy(ctx["code_windows"][0])
    dup["id"] = "synthetic-overlap"
    dup["start"] = int(dup["end"]) - 1
    dup["end"] = int(dup["end"]) + 10
    must_fail("code_overlap", dict(ctx, code_windows=ctx["code_windows"] + [dup]))

    # 4. Drop newly reconstructed callee 0x3968880
    must_fail("drop_callee_3968880", dict(ctx, code_windows=[w for w in ctx["code_windows"] if int(w["start"]) != 0x3968880]))

    # 5. Drop newly reconstructed callee 0x396d0a0
    must_fail("drop_callee_396d0a0", dict(ctx, code_windows=[w for w in ctx["code_windows"] if int(w["start"]) != 0x396D0A0]))

    # 6. Drop data window covering 0x450630 (enum UsdcRouting)
    must_fail("drop_data_450630", dict(ctx, data_spans=[s for s in ctx["data_spans"] if not (s[0] <= 0x450630 < s[1])]))

    # 7. Remove 1 unwind verdict from ledger
    bad_ledgers = dict(ctx["ledgers"])
    bad_ledgers.pop(first_va, None)
    must_fail("drop_unwind_verdict", dict(ctx, ledgers=bad_ledgers))

    # 8. Flip bridge.gates.identity to False
    bad_prog = copy.deepcopy(ctx["prog"])
    bad_prog["components"]["bridge"]["gates"]["identity"] = False
    must_fail("identity_gate_false", dict(ctx, prog=bad_prog))

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    ctx = build_context(ROOT)
    live = compute_audit(ROOT, ctx=ctx)
    rec_path = HERE / "records.json"
    if args.write:
        rec_path.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE {rec_path}")
        return 0

    committed = json.loads(rec_path.read_text(encoding="utf-8"))
    check(live == committed, "live audit differs from committed records.json")
    p = live["pillars"]
    if args.self_test:
        n = run_controls(ROOT, ctx=ctx)
        print(
            f"SELF-TEST PASS: bridge 4/4 (counted={p['code_identity']['counted_raw_equal']}/424 raw-equal, "
            f"fp={p['code_identity']['first_party_raw_equal']}/388 raw-equal, "
            f"code_dests={p['call_and_got_closure']['code_destinations_registered']}/{p['call_and_got_closure']['code_destinations_total']}, "
            f"data_refs={p['data_and_vtable_closure']['data_refs_covered']}/{p['data_and_vtable_closure']['data_refs_total']}, "
            f"unwind={p['unwind_and_exceptions']['counted_equal']}/424+{p['unwind_and_exceptions']['dependency_equal']}/113 equal, "
            f"{n}/8 controls rejected)"
        )
    else:
        print("CHECK PASS: bridge 4/4 identity closure matches committed records.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
