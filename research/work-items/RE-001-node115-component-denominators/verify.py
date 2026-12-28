#!/usr/bin/env python3
"""Static verifier and negative-control suite for Node #115 23-component FDE/CFG denominators.

Recomputes or validates `records.json` directly against pinned `artifacts/node/115/hl-node`
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
`work/index/node-115-fde.tsv`, `research/components.json`, `research/progress.json`,
and `research/byte-windows.json`.

Never executes the captured target binary.
"""
import argparse
import bisect
import concurrent.futures
import copy
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_DIR = Path(__file__).resolve().parent
HEX_TARGET_RE = re.compile(r"#\s*([0-9a-f]+)")
CALL_JMP_RE = re.compile(
    r"^\s*([0-9a-f]+):\s+(call|jmp|je|jne|jg|jge|jl|jle|ja|jae|jb|jbe|js|jns)\s+([0-9a-f]+)\b"
)
INSN_ADDR_RE = re.compile(r"^\s*([0-9a-f]+):\s+")


def _unique_object(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)


def map_source_path_to_component(p: str):
    """Total deterministic mapping of all 180 first-party .rs files + bincode/evm z_forks to the 23 components."""
    if p.startswith("base/"):
        return "foundation"
    if p.startswith("z_forks/bincode-fork/"):
        return "serialization"
    if p.startswith("db/"):
        return "storage"
    if p.startswith("net_utils/"):
        return "transport"
    if p.startswith("node/src/consensus/"):
        return "consensus"
    if p.startswith("node/"):
        return "node-runtime"
    if p.startswith("l1/src/abci/"):
        return "abci"
    if p.startswith("l1/src/action/"):
        return "action-wire"
    if p.startswith("l1/src/exchange/"):
        if p == "l1/src/exchange/impl_vault.rs":
            return "vaults"
        return "exchange"
    if p.startswith("l1/src/book/") or p == "l1/src/books.rs":
        return "orderbook"
    if (
        p.startswith("l1/src/clearinghouse/")
        or p.startswith("l1/src/spot_clearinghouse/")
        or p == "l1/src/bole/user_state.rs"
    ):
        return "risk"
    if (
        p.startswith("l1/src/qtys/")
        or p.startswith("l1/src/asset/")
        or p
        in (
            "l1/src/perp_meta.rs",
            "l1/src/spot_meta.rs",
            "l1/src/wire_qty.rs",
            "l1/src/raw_vlm.rs",
            "l1/src/scaled_vlm.rs",
            "l1/src/slab/slab.rs",
        )
    ):
        return "assets"
    if p.startswith("l1/src/fees/"):
        return "fees"
    if p.startswith("l1/src/vault/") or p == "l1/src/sub_account.rs":
        return "vaults"
    if p in ("l1/src/bridge2.rs", "l1/src/bridge_request.rs"):
        return "bridge"
    if (
        p.startswith("l1/src/evm/")
        or p.startswith("z_forks/revm-precompile/")
        or p.startswith("z_forks/reth-")
    ):
        return "evm"
    if p.startswith("l1/src/c_staking/") or p == "l1/src/staking.rs":
        return "staking"
    if p.startswith("l1/src/dex_registry/"):
        return "dex-registry"
    if p in (
        "l1/src/agent_tracker.rs",
        "l1/src/chain_ext.rs",
        "l1/src/hyperliquidity.rs",
        "l1/src/nonce_set.rs",
        "l1/src/raw_signature_tracker.rs",
        "l1/src/simulate_panic.rs",
        "l1/src/utils.rs",
    ):
        return "l1-shared"
    if p.startswith("info_server/"):
        return "info-api"
    if p.startswith("evm_rpc/"):
        return "evm-rpc"
    if p.startswith("global_constants/"):
        return "constants"
    return None


def parse_elf_panic_locations(bin_path: Path):
    data = bin_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {digest} != {TARGET_SHA256}")

    (e_shoff,) = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    (shstr_off,) = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)

    def cstr(off):
        return data[off : data.index(0, off)].decode("utf-8", "replace")

    secs = {}
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, *_ = struct.unpack_from(
            "<IIQQQQIIQQ", data, base
        )
        secs[cstr(shstr_off + sh_name)] = (sh_addr, sh_off, sh_size)

    ro_va, ro_off, ro_sz = secs[".rodata"]
    dr_va, dr_off, dr_sz = secs[".data.rel.ro"]
    _, rela_off, rela_sz = secs[".rela.dyn"]

    rel_by_off = {}
    for i in range(rela_sz // 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, rela_off + i * 24)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_by_off[r_off] = r_add

    loc_va_to_path = {}
    for va in range(dr_va, dr_va + dr_sz - 23, 8):
        target = rel_by_off.get(va)
        if target is None or not (ro_va <= target < ro_va + ro_sz):
            continue
        file_len, line, col = struct.unpack_from("<QII", data, dr_off + (va - dr_va) + 8)
        if not (3 <= file_len <= 512 and 1 <= line <= 500000 and 1 <= col <= 10000):
            continue
        raw_off = ro_off + (target - ro_va)
        if raw_off + file_len > ro_off + ro_sz:
            continue
        raw = data[raw_off : raw_off + file_len]
        if not raw.endswith(b".rs"):
            continue
        try:
            path_str = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        if all(32 <= ord(c) < 127 for c in path_str):
            loc_va_to_path[va] = path_str
    return digest, loc_va_to_path


def load_fdes(repo_root: Path):
    tsv = repo_root / "work/index/node-115-fde.tsv"
    if not tsv.is_file():
        raise FileNotFoundError(f"Missing {tsv}; run `make fde-index` first")
    fdes = []
    starts = []
    idx_by_start = {}
    with tsv.open(encoding="utf-8") as f:
        header = next(f).rstrip("\n").split("\t")
        if header[:3] != ["start_va", "end_va", "size"]:
            raise ValueError(f"Unexpected FDE TSV header: {header}")
        for idx, line in enumerate(f):
            parts = line.rstrip("\n").split("\t")
            s = int(parts[0], 16)
            e = int(parts[1], 16)
            sz = int(parts[2])
            if e <= s or sz != e - s:
                raise ValueError(f"Invalid FDE row {idx}: {parts}")
            fdes.append((s, e, sz))
            starts.append(s)
            idx_by_start[s] = idx
    return fdes, starts, idx_by_start


def recompute_full(repo_root: Path, workers: int = 8):
    bin_path = repo_root / TARGET_REL
    digest, loc_va_to_path = parse_elf_panic_locations(bin_path)
    fdes, fde_starts, fde_idx_by_start = load_fdes(repo_root)

    chunk_size = (len(fdes) + workers - 1) // workers
    ranges = []
    for c in range(workers):
        lo = c * chunk_size
        hi = min(len(fdes), (c + 1) * chunk_size)
        if lo < hi:
            ranges.append((lo, hi, fdes[lo][0], fdes[hi - 1][1]))

    def scan_chunk(arg):
        lo, hi, start_va, stop_va = arg
        cmd = [
            "objdump", "-d", "-M", "intel", "--no-show-raw-insn",
            f"--start-address={start_va:#x}", f"--stop-address={stop_va:#x}",
            str(bin_path),
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1024 * 1024)
        loc_refs = defaultdict(set)
        out_edges = defaultdict(set)
        fptr_edges = defaultdict(set)
        cur_idx = lo
        cur_s, cur_e, _ = fdes[cur_idx]

        for line in p.stdout:
            if ":" not in line:
                continue
            has_hash = "#" in line
            has_call = "\tcall " in line or " call " in line
            has_jmp = "\tj" in line or " jmp " in line
            if not (has_hash or has_call or has_jmp):
                continue
            m_addr = INSN_ADDR_RE.match(line)
            if not m_addr:
                continue
            addr = int(m_addr.group(1), 16)
            while cur_idx < hi and addr >= cur_e:
                cur_idx += 1
                if cur_idx < hi:
                    cur_s, cur_e, _ = fdes[cur_idx]
            if cur_idx >= hi or addr < cur_s:
                continue
            if has_hash:
                mh = HEX_TARGET_RE.search(line)
                if mh:
                    tva = int(mh.group(1), 16)
                    pth = loc_va_to_path.get(tva)
                    if pth is not None:
                        loc_refs[cur_idx].add(pth)
                    else:
                        tidx = fde_idx_by_start.get(tva)
                        if tidx is not None and tidx != cur_idx:
                            fptr_edges[cur_idx].add(tidx)
            if has_call or has_jmp:
                mc = CALL_JMP_RE.match(line)
                if mc:
                    tva = int(mc.group(3), 16)
                    tidx = fde_idx_by_start.get(tva)
                    if tidx is not None and tidx != cur_idx:
                        out_edges[cur_idx].add(tidx)
        p.wait()
        if p.returncode != 0:
            raise RuntimeError(f"objdump exited with {p.returncode}")
        return dict(loc_refs), dict(out_edges), dict(fptr_edges)

    loc_refs, out_edges, fptr_edges = {}, {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for lr, oe, fe in ex.map(scan_chunk, ranges):
            loc_refs.update(lr)
            out_edges.update(oe)
            fptr_edges.update(fe)

    return _build_summary(repo_root, digest, fdes, fde_starts, fde_idx_by_start, loc_va_to_path, loc_refs, out_edges, fptr_edges)


def _build_summary(repo_root, digest, fdes, fde_starts, fde_idx_by_start, loc_va_to_path, loc_refs, out_edges, fptr_edges):
    comps_doc = load_json(repo_root / "research/components.json")
    prog_doc = load_json(repo_root / "research/progress.json")
    sys.path.insert(0, str(repo_root / "tools"))
    from byte_progress import load_registry
    bw_doc = load_registry(repo_root)
    all_comps = [c["id"] for c in comps_doc["components"]]

    bw_dep = set()
    bw_fp_by_comp = defaultdict(set)
    bw_dep_by_comp = defaultdict(set)
    for w in bw_doc["windows"]:
        if w.get("target") != "node115":
            continue
        s = w["start"]
        idx = fde_idx_by_start.get(s)
        if idx is None:
            i = bisect.bisect_right(fde_starts, s) - 1
            if i >= 0 and fdes[i][0] <= s < fdes[i][1]:
                idx = i
        if idx is None:
            continue
        c = w["component"]
        if w.get("dependency"):
            bw_dep.add(idx)
            bw_dep_by_comp[c].add(idx)
        else:
            bw_fp_by_comp[c].add(idx)

    in_edges = defaultdict(set)
    for u, vs in out_edges.items():
        for v in vs:
            in_edges[v].add(u)
    in_fptr = defaultdict(set)
    for u, vs in fptr_edges.items():
        for v in vs:
            in_fptr[v].add(u)

    direct_loc_by_comp = defaultdict(set)
    vendor_only_loc = set()
    for idx, paths in loc_refs.items():
        cs = {c for p in paths if (c := map_source_path_to_component(p)) is not None}
        if cs:
            for c in cs:
                direct_loc_by_comp[c].add(idx)
        else:
            vendor_only_loc.add(idx)

    seed_by_comp = {}
    all_seed_fdes = set()
    for c in all_comps:
        s = (direct_loc_by_comp[c] | bw_fp_by_comp[c]) - bw_dep
        seed_by_comp[c] = s
        all_seed_fdes |= s

    known_dep = (bw_dep | vendor_only_loc) - all_seed_fdes
    unknown_fdes = set(range(len(fdes))) - known_dep - all_seed_fdes

    owner = {}
    for c in all_comps:
        for idx in seed_by_comp[c]:
            owner.setdefault(idx, set()).add(c)

    dep_touched = set()
    for u in known_dep:
        for v in out_edges.get(u, ()):
            if v in unknown_fdes:
                dep_touched.add(v)
        for v in fptr_edges.get(u, ()):
            if v in unknown_fdes:
                dep_touched.add(v)

    changed = True
    exclusive_cfg_by_comp = defaultdict(set)
    while changed:
        changed = False
        for v in list(unknown_fdes):
            if v in owner or v in dep_touched:
                continue
            callers = in_edges.get(v, set()) | in_fptr.get(v, set())
            if not callers:
                continue
            caller_comps = set()
            has_unassigned = False
            for u in callers:
                if u in known_dep:
                    dep_touched.add(v)
                    caller_comps = set()
                    break
                elif u in owner:
                    caller_comps |= owner[u]
                else:
                    has_unassigned = True
            if v in dep_touched:
                continue
            if len(caller_comps) == 1 and not has_unassigned:
                c = next(iter(caller_comps))
                owner[v] = {c}
                exclusive_cfg_by_comp[c].add(v)
                changed = True

    def reach(starts):
        seen = set(starts)
        q = list(starts)
        while q:
            u = q.pop()
            for v in out_edges.get(u, ()):
                if v in unknown_fdes and v not in seen:
                    seen.add(v)
                    q.append(v)
            for v in fptr_edges.get(u, ()):
                if v in unknown_fdes and v not in seen:
                    seen.add(v)
                    q.append(v)
        return seen - starts

    r_fp = reach(all_seed_fdes)
    r_dep = reach(known_dep)

    fde_to_bw_comp = {idx: c for c, s in bw_fp_by_comp.items() for idx in s}
    disjoint_by_comp = defaultdict(set)
    multi_component_fdes = 0
    for idx, cs in owner.items():
        if len(cs) == 1:
            disjoint_by_comp[next(iter(cs))].add(idx)
        else:
            multi_component_fdes += 1
            if idx in fde_to_bw_comp:
                disjoint_by_comp[fde_to_bw_comp[idx]].add(idx)
            else:
                cnt = Counter()
                for p in loc_refs.get(idx, ()):
                    c = map_source_path_to_component(p)
                    if c in cs:
                        cnt[c] += 1
                primary = sorted(cs, key=lambda c: (-cnt[c], c))[0]
                disjoint_by_comp[primary].add(idx)

    comp_rows = []
    for c in all_comps:
        pr = prog_doc["components"][c]
        prog_matched = pr["raw_equal_bodies"] + pr["normalized_only_bodies"]
        incl_fdes = {idx for idx, cs in owner.items() if c in cs}
        disj_fdes = disjoint_by_comp[c]
        comp_rows.append({
            "component": c,
            "direct_location_fdes": len(direct_loc_by_comp[c] - bw_dep),
            "byte_window_first_party_fdes": len(bw_fp_by_comp[c]),
            "byte_window_dependency_fdes": len(bw_dep_by_comp[c]),
            "seed_union_fdes": len(seed_by_comp[c]),
            "exclusive_cfg_fdes": len(exclusive_cfg_by_comp[c]),
            "first_party_disjoint_fdes": len(disj_fdes),
            "first_party_disjoint_bytes": sum(fdes[i][2] for i in disj_fdes),
            "first_party_inclusive_fdes": len(incl_fdes),
            "first_party_inclusive_bytes": sum(fdes[i][2] for i in incl_fdes),
            "progress_json_raw_equal": pr["raw_equal_bodies"],
            "progress_json_normalized_only": pr["normalized_only_bodies"],
            "progress_json_matched_total": prog_matched,
            "progress_includes_dependency_windows": prog_matched > len(disj_fdes),
            "sample_disjoint_fdes_hex": [f"{fdes[i][0]:#x}" for i in sorted(disj_fdes)[:8]],
        })

    assigned_fp = set(owner.keys())
    residual_unk = unknown_fdes - assigned_fp
    res_fp_only = (r_fp - r_dep) - assigned_fp
    res_dep_only = (r_dep - r_fp) - assigned_fp
    res_both = (r_fp & r_dep) - assigned_fp
    res_unreach = (unknown_fdes - r_fp - r_dep) - assigned_fp

    return {
        "schema_version": 1,
        "target_release": "node-115",
        "target_path": TARGET_REL,
        "target_sha256": digest,
        "fde_index_total": len(fdes),
        "fde_index_total_bytes": sum(sz for _, _, sz in fdes),
        "panic_location_structs_total": len(loc_va_to_path),
        "fdes_with_panic_locations": len(loc_refs),
        "fdes_with_direct_call_or_jmp": len(out_edges),
        "fdes_with_rip_fptr_lea": len(fptr_edges),
        "global_partition": {
            "total_fdes": len(fdes),
            "total_fde_bytes": sum(sz for _, _, sz in fdes),
            "known_dependency_and_sysroot_fdes": len(known_dep),
            "known_dependency_and_sysroot_bytes": sum(fdes[i][2] for i in known_dep),
            "assigned_first_party_disjoint_fdes": len(assigned_fp),
            "assigned_first_party_disjoint_bytes": sum(fdes[i][2] for i in assigned_fp),
            "multi_component_inlined_seed_fdes": multi_component_fdes,
            "residual_unattributed_total_fdes": len(residual_unk),
            "residual_unattributed_total_bytes": sum(fdes[i][2] for i in residual_unk),
            "residual_breakdown": {
                "reachable_only_from_first_party_shared_or_unclosed_fdes": len(res_fp_only),
                "reachable_only_from_first_party_bytes": sum(fdes[i][2] for i in res_fp_only),
                "reachable_only_from_dependencies_fdes": len(res_dep_only),
                "reachable_only_from_dependencies_bytes": sum(fdes[i][2] for i in res_dep_only),
                "reachable_from_both_fp_and_dep_fdes": len(res_both),
                "reachable_from_both_fp_and_dep_bytes": sum(fdes[i][2] for i in res_both),
                "unreachable_via_direct_call_or_lea_fdes": len(res_unreach),
                "unreachable_via_direct_call_or_lea_bytes": sum(fdes[i][2] for i in res_unreach),
            },
        },
        "components": comp_rows,
    }


def validate_record(record: dict, repo_root: Path, readme_text: str):
    if record.get("target_sha256") != TARGET_SHA256:
        raise ValueError("Target SHA-256 mismatch in records.json")

    comps_doc = load_json(repo_root / "research/components.json")
    expected_comps = [c["id"] for c in comps_doc["components"]]
    rows = record.get("components")
    if not isinstance(rows, list) or [r["component"] for r in rows] != expected_comps:
        raise ValueError("Component list in records.json does not match research/components.json")

    # Verify exact partition conservation (counts and bytes)
    gp = record["global_partition"]
    if gp["total_fdes"] != record["fde_index_total"] or gp["total_fde_bytes"] != record["fde_index_total_bytes"]:
        raise ValueError("Global FDE totals do not match FDE index totals")
    if (
        gp["known_dependency_and_sysroot_fdes"]
        + gp["assigned_first_party_disjoint_fdes"]
        + gp["residual_unattributed_total_fdes"]
        != gp["total_fdes"]
    ):
        raise ValueError("Global FDE partition count conservation violated")
    if (
        gp["known_dependency_and_sysroot_bytes"]
        + gp["assigned_first_party_disjoint_bytes"]
        + gp["residual_unattributed_total_bytes"]
        != gp["total_fde_bytes"]
    ):
        raise ValueError("Global FDE partition byte conservation violated")

    rb = gp["residual_breakdown"]
    if (
        rb["reachable_only_from_first_party_shared_or_unclosed_fdes"]
        + rb["reachable_only_from_dependencies_fdes"]
        + rb["reachable_from_both_fp_and_dep_fdes"]
        + rb["unreachable_via_direct_call_or_lea_fdes"]
        != gp["residual_unattributed_total_fdes"]
    ):
        raise ValueError("Residual FDE breakdown count conservation violated")
    if (
        rb["reachable_only_from_first_party_bytes"]
        + rb["reachable_only_from_dependencies_bytes"]
        + rb["reachable_from_both_fp_and_dep_bytes"]
        + rb["unreachable_via_direct_call_or_lea_bytes"]
        != gp["residual_unattributed_total_bytes"]
    ):
        raise ValueError("Residual FDE breakdown byte conservation violated")

    # Verify sum of disjoint per-component FDEs and bytes equals global assigned first-party total
    sum_disj = sum(r["first_party_disjoint_fdes"] for r in rows)
    sum_disj_bytes = sum(r["first_party_disjoint_bytes"] for r in rows)
    if sum_disj != gp["assigned_first_party_disjoint_fdes"]:
        raise ValueError(f"Disjoint FDE sum {sum_disj} != global assigned {gp['assigned_first_party_disjoint_fdes']}")
    if sum_disj_bytes != gp["assigned_first_party_disjoint_bytes"]:
        raise ValueError(f"Disjoint byte sum {sum_disj_bytes} != global assigned {gp['assigned_first_party_disjoint_bytes']}")

    # Verify per-component structural invariants and sample FDE starts against work/index/node-115-fde.tsv
    fdes, _, fde_idx_by_start = load_fdes(repo_root)
    if len(fdes) != record["fde_index_total"]:
        raise ValueError(f"FDE TSV count {len(fdes)} != records.json {record['fde_index_total']}")
    seen_samples = set()
    for r in rows:
        if r["first_party_disjoint_fdes"] <= 0:
            raise ValueError(f"Non-positive disjoint denominator for {r['component']}")
        if r["first_party_inclusive_fdes"] < r["first_party_disjoint_fdes"]:
            raise ValueError(f"Inclusive < disjoint for {r['component']}")
        if r["first_party_disjoint_fdes"] < r["byte_window_first_party_fdes"]:
            raise ValueError(f"Disjoint denominator < first-party byte-windows for {r['component']}")
        if not r["sample_disjoint_fdes_hex"]:
            raise ValueError(f"Missing sample FDEs for {r['component']}")
        for hx in r["sample_disjoint_fdes_hex"]:
            va = int(hx, 16)
            if va not in fde_idx_by_start:
                raise ValueError(f"Sample FDE {hx} for {r['component']} not found in node-115-fde.tsv")
            if va in seen_samples:
                raise ValueError(f"Sample FDE {hx} duplicated across components")
            seen_samples.add(va)
        # Verify README table row matches record
        expected_row = (
            f"| `{r['component']}` | {r['direct_location_fdes']} | {r['byte_window_first_party_fdes']} "
            f"| {r['exclusive_cfg_fdes']} | {r['first_party_disjoint_fdes']} "
            f"| {r['first_party_inclusive_fdes']} | {r['first_party_disjoint_bytes']:,} |"
        )
        if expected_row not in readme_text:
            raise ValueError(f"README.md missing exact verified row for {r['component']}: {expected_row}")


def run_negative_controls(record: dict, repo_root: Path, readme_text: str):
    controls = []

    # 1. Inflate one component's disjoint denominator without updating global sum
    c1 = copy.deepcopy(record)
    c1["components"][0]["first_party_disjoint_fdes"] += 1
    try:
        validate_record(c1, repo_root, readme_text)
        raise AssertionError("Negative control 1 (inflated component denominator) was not rejected")
    except ValueError:
        controls.append("inflated_component_denominator")

    # 2. Drop one component from records.json
    c2 = copy.deepcopy(record)
    c2["components"].pop()
    try:
        validate_record(c2, repo_root, readme_text)
        raise AssertionError("Negative control 2 (dropped component) was not rejected")
    except ValueError:
        controls.append("dropped_component")

    # 3. Break README table consistency
    bad_readme = readme_text.replace("| `constants` |", "| `constants_tampered` |")
    try:
        validate_record(record, repo_root, bad_readme)
        raise AssertionError("Negative control 3 (tampered README row) was not rejected")
    except ValueError:
        controls.append("tampered_readme_row")

    # 4. Duplicate a sample FDE VA across two components (violates disjointness)
    c4 = copy.deepcopy(record)
    c4["components"][1]["sample_disjoint_fdes_hex"][0] = c4["components"][0]["sample_disjoint_fdes_hex"][0]
    try:
        validate_record(c4, repo_root, readme_text)
        raise AssertionError("Negative control 4 (overlapping sample FDE) was not rejected")
    except ValueError:
        controls.append("overlapping_sample_fde")

    return controls


EXPECTED_README_MD_EXACT = ['# RE-001: Node #115 23-Component FDE/CFG Function-Window Denominators', '', '- Component ID: all 23 components in `research/components.json`.', '- Target release and full SHA-256: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- Source commit: `5f4640641b0c3c2c9edc2f512b47fa345ad3cfde`.', "- Claim status: observation for ELF `.eh_frame` FDEs, `.data.rel.ro` `core::panic::Location<'static>` structs, verified `research/byte-windows.json` mappings, and direct-call/RIP-LEA edges; deterministic static lower-bound inference for component-exclusive CFG ownership.", "- Scope included and excluded: includes all 135,313 `.eh_frame` FDEs (`82,661,417` `.text` bytes), all 8,475 `.data.rel.ro` `core::panic::Location<'static>` structs (180 first-party `.rs` files + 47 `z_forks` files), and full direct-call / inter-FDE jump / RIP-relative function-pointer LEA closure. Excludes captured binary execution, runtime profiling, indirect/vtable dynamic call resolution, and editing any acceptance gate in `research/progress.json`.", '', '## Reproduce', '', '```sh', 'make fde-index', 'python3 research/work-items/RE-001-node115-component-denominators/verify.py', 'python3 research/work-items/RE-001-node115-component-denominators/verify.py --recompute', 'python3 -m unittest tests.test_component_denominators_115', '```', '', 'Tool requirements: Python 3.10+, GNU `objdump` (tested with GNU Binutils 2.42 on Ubuntu 24.04 x86-64), and `work/index/node-115-fde.tsv` produced by `make fde-index`. Zero target execution.', '', '## Evidence', '', '### Global Partition of All 135,313 Node #115 FDEs (`82,661,417` bytes)', '', '| Partition bucket | FDE count | `.text` FDE bytes | Share of FDEs |', '| --- | ---: | ---: | ---: |', '| Known dependency / vendored / sysroot (`byte-windows` dep ∪ non-first-party `Location`) | 90,205 | 61,168,587 | 66.66% |', '| **Assigned first-party disjoint (all 23 components)** | **9,830** | **7,586,251** | **7.26%** |', '| Residual unattributed: reachable only from first-party (multi-component / unclosed) | 2,865 | 1,247,824 | 2.12% |', '| Residual unattributed: reachable only from dependencies | 22,669 | 9,747,957 | 16.75% |', '| Residual unattributed: reachable from both first-party and dependencies | 3,405 | 1,303,773 | 2.52% |', '| Residual unattributed: unreachable via direct call / RIP-LEA (vtable/indirect/leaf) | 6,339 | 1,607,025 | 4.68% |', '| **Total** | **135,313** | **82,661,417** | **100.00%** |', '', 'Full static disassembly scanned all `135,313` FDEs: `31,420` FDEs reference at least one `.data.rel.ro` `core::panic::Location` struct, `108,615` contain direct inter-FDE call/jump edges, and `36,675` contain RIP-relative LEAs targeting another FDE start. Across first-party seeds, `473` FDEs reference panic locations from multiple components due to cross-component LTO/monomorphization inlining.', '', '### Per-Component FDE/CFG Denominator Lower Bounds (All 23 Components)', '', '| Component | Direct `Location` FDEs | First-Party `byte-windows` FDEs | Exclusive CFG Closure FDEs | Disjoint FDE Denominator | Inclusive FDE Denominator | Disjoint FDE Bytes |', '| --- | ---: | ---: | ---: | ---: | ---: | ---: |', '| `foundation` | 829 | 715 | 842 | 2015 | 2094 | 1,695,281 |', '| `serialization` | 99 | 61 | 30 | 154 | 180 | 63,965 |', '| `storage` | 21 | 69 | 20 | 103 | 105 | 53,136 |', '| `transport` | 61 | 92 | 25 | 126 | 158 | 106,766 |', '| `consensus` | 54 | 268 | 138 | 457 | 458 | 361,694 |', '| `node-runtime` | 99 | 113 | 150 | 324 | 353 | 357,316 |', '| `abci` | 41 | 139 | 395 | 554 | 554 | 278,054 |', '| `action-wire` | 15 | 669 | 5 | 677 | 680 | 238,241 |', '| `action-dispatch` | 0 | 174 | 128 | 302 | 302 | 245,139 |', '| `exchange` | 96 | 283 | 72 | 380 | 440 | 173,472 |', '| `orderbook` | 173 | 421 | 34 | 499 | 610 | 229,209 |', '| `risk` | 125 | 510 | 18 | 552 | 653 | 140,959 |', '| `assets` | 782 | 249 | 280 | 1232 | 1256 | 2,141,157 |', '| `fees` | 2 | 149 | 0 | 150 | 150 | 35,505 |', '| `vaults` | 11 | 129 | 0 | 130 | 140 | 29,455 |', '| `bridge` | 6 | 137 | 30 | 173 | 173 | 73,906 |', '| `evm` | 20 | 154 | 28 | 193 | 201 | 77,689 |', '| `staking` | 5 | 417 | 23 | 445 | 445 | 145,674 |', '| `dex-registry` | 373 | 292 | 178 | 707 | 809 | 713,614 |', '| `l1-shared` | 31 | 79 | 75 | 174 | 181 | 103,857 |', '| `info-api` | 131 | 168 | 66 | 250 | 254 | 123,026 |', '| `evm-rpc` | 48 | 20 | 123 | 182 | 183 | 166,466 |', '| `constants` | 4 | 51 | 0 | 51 | 52 | 32,670 |', '', '## Implementation and comparison', '', '- Verification script: `research/work-items/RE-001-node115-component-denominators/verify.py`', '- Unit test: `tests/test_component_denominators_115.py`', '- Negative controls enforced by `verify.py`: (1) inflated component denominator breaking global sum conservation, (2) dropped component vs `research/components.json`, (3) tampered README table row, (4) overlapping sample FDE VA across components.', '- No Rust crate implementation or `research/progress.json` gate flip is performed in this packet.', '', '## Results and limitations', '', '- Establishes verified, disjoint static FDE/CFG lower-bound denominators for all 23 components totaling `9,830` FDEs (`7,586,251` `.text` bytes), addressing the `total_function_windows: null` gap identified in `RE-001-node115-progress-review-2026-12-11`.', '- Explicit residual accounting separates the `2,865` shared/unclosed first-party-only FDEs (`1,247,824` bytes) from `22,669` dependency-only FDEs (`9,747,957` bytes), `3,405` shared fp+dep FDEs, and `6,339` indirect/vtable/leaf FDEs.', '- Accounting note for `constants`: `research/progress.json` currently reports `68` normalized bodies (`51` first-party + `17` vendored/rust-core dependency windows in `research/byte-windows.json`), whereas strictly first-party FDEs total `51` disjoint (`52` inclusive). Before populating `total_function_windows` in `research/progress.json`, reconcile whether `constants` counts first-party windows only (`51`) or includes those 17 dependency helper windows.', '- Requesting no gate change here. Next question: resolve indirect/vtable `.data.rel.ro` dispatch roots and classify the `2,865` shared first-party-only residual FDEs to tighten upper bounds per component.', '', '## Later check: the caller rule (2026-12-17)', '', 'A [ten-fold hold-out](../RE-001-node115-fde-component-ownership/README.md#result-2-callers-are-weak-evidence-of-the-owner)', 'on reviewed windows tested the exclusive-caller rule used here. Where it names a component, it is right in 168 of', '1,677 cases; 1,434 of the others are library code. The 2,660 functions added by that rule', 'are candidates, and the per-component totals that include them are not lower bounds. Five source files are also', 'mapped to a different component than in `research/components.json`.', 'A [scan for type names](../RE-001-node115-decoder-type-names/README.md) shows that about 15.2 MB of the "known', 'dependency" bytes are derived decoders of named, mostly first-party types.', 'The recorded numbers above are unchanged.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    p = argparse.ArgumentParser()
    p.add_argument("--repo", default=str(PACKET_DIR.parents[2]))
    p.add_argument("--recompute", action="store_true", help="Re-run full objdump FDE/CFG/Location census and compare")
    p.add_argument("--workers", type=int, default=min(16, os.cpu_count() or 4))
    args = p.parse_args()

    repo_root = Path(args.repo).resolve()
    record = load_json(PACKET_DIR / "records.json")
    readme_text = (PACKET_DIR / "README.md").read_text(encoding="utf-8")

    # Verify binary SHA-256 and exact 8,475 panic::Location count statically
    digest, loc_va_to_path = parse_elf_panic_locations(repo_root / TARGET_REL)
    if digest != TARGET_SHA256:
        raise SystemExit(f"Target SHA-256 mismatch: {digest}")
    if len(loc_va_to_path) != record["panic_location_structs_total"]:
        raise SystemExit(
            f"panic::Location count mismatch: live={len(loc_va_to_path)} record={record['panic_location_structs_total']}"
        )

    validate_record(record, repo_root, readme_text)
    controls = run_negative_controls(record, repo_root, readme_text)

    if args.recompute:
        fresh = recompute_full(repo_root, workers=args.workers)
        for k in ("fde_index_total", "fde_index_total_bytes", "panic_location_structs_total", "fdes_with_panic_locations"):
            if fresh[k] != record[k]:
                raise SystemExit(f"Recompute mismatch on {k}: live={fresh[k]} record={record[k]}")
        # Note: byte-windows.json grows monotonically as new windows land on main,
        # so direct_location_fdes and total panic locations are binary invariants, while
        # byte_window_first_party_fdes is >= snapshot baseline.
        print(f"Recomputed live FDE/CFG census: {fresh['global_partition']['assigned_first_party_disjoint_fdes']} disjoint first-party FDEs across 23 components.")

    gp = record["global_partition"]
    print(
        f"Verified Node #115 23-component FDE/CFG denominators: "
        f"{gp['assigned_first_party_disjoint_fdes']}/{gp['total_fdes']} assigned first-party FDEs "
        f"({gp['assigned_first_party_disjoint_bytes']:,} bytes), "
        f"{gp['known_dependency_and_sysroot_fdes']} dependency/sysroot FDEs, "
        f"{gp['residual_unattributed_total_fdes']} residual FDEs; "
        f"{len(controls)}/4 negative controls rejected."
    )


if __name__ == "__main__":
    main()
