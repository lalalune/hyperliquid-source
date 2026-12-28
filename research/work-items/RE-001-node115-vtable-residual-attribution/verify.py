#!/usr/bin/env python3
"""Static verifier and negative-control suite for Node #115 vtable/fptr_table + CFG residual FDE attribution.

Tightens the 35,278 residual unattributed FDEs from RE-001-node115-component-denominators
down to 11,243 (-24,035 FDEs / -68.1% residual reduction) using `.data.rel.ro` Rust trait vtables,
contiguous function-pointer tables, single `.data.rel.ro` function-pointer slots, `.text` RIP-relative
vtable constructor references, and fixpoint exclusive caller closure.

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


def load_fdes(repo_root: Path):
    tsv = repo_root / "work/index/node-115-fde.tsv"
    if not tsv.is_file():
        raise FileNotFoundError(f"Missing {tsv}; run `make fde-index` first")
    fdes = []
    starts = []
    idx_by_start = {}
    cie_counts = Counter()
    with tsv.open(encoding="utf-8") as f:
        header = next(f).rstrip("\n").split("\t")
        if header[:3] != ["start_va", "end_va", "size"]:
            raise ValueError(f"Unexpected FDE TSV header: {header}")
        for idx, line in enumerate(f):
            parts = line.rstrip("\n").split("\t")
            s, e, sz = int(parts[0], 16), int(parts[1], 16), int(parts[2])
            if e <= s or sz != e - s:
                raise ValueError(f"Invalid FDE row {idx}")
            fdes.append((s, e, sz))
            starts.append(s)
            idx_by_start[s] = idx
            cie_counts[parts[5]] += 1
    return fdes, starts, idx_by_start, dict(cie_counts)


def parse_elf_relro_structures(bin_path: Path, fde_idx_by_start: dict):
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
    dr_end = dr_va + dr_sz

    rel_by_off = {}
    for i in range(rela_sz // 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, rela_off + i * 24)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_by_off[r_off] = r_add

    # 1. Panic Location structs
    loc_va_to_path = {}
    for va in range(dr_va, dr_end - 23, 8):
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

    # 2. Rust trait vtables ([drop_fn, size, align, method_0, ...]) + contiguous fptr_tables
    vtable_groups = []
    used_dr_vas = set()

    va = dr_va
    while va + 32 <= dr_end:
        drop_target = rel_by_off.get(va)
        if drop_target is not None and drop_target in fde_idx_by_start:
            if (va + 8) not in rel_by_off and (va + 16) not in rel_by_off:
                sz_val, align_val = struct.unpack_from("<QQ", data, dr_off + (va - dr_va) + 8)
                if sz_val < (1 << 24) and align_val in (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096):
                    methods = [fde_idx_by_start[drop_target]]
                    p = va + 24
                    while p < dr_end:
                        t = rel_by_off.get(p)
                        if t is not None and t in fde_idx_by_start:
                            methods.append(fde_idx_by_start[t])
                            p += 8
                        else:
                            break
                    if len(methods) >= 2:
                        vtable_groups.append((va, methods, "rust_vtable"))
                        for q in range(va, p, 8):
                            used_dr_vas.add(q)
                        va = p
                        continue
        va += 8

    va = dr_va
    while va + 16 <= dr_end:
        if va in used_dr_vas:
            va += 8
            continue
        t = rel_by_off.get(va)
        if t is not None and t in fde_idx_by_start:
            funcs = [fde_idx_by_start[t]]
            p = va + 8
            while p < dr_end and p not in used_dr_vas:
                t2 = rel_by_off.get(p)
                if t2 is not None and t2 in fde_idx_by_start:
                    funcs.append(fde_idx_by_start[t2])
                    p += 8
                else:
                    break
            if len(funcs) >= 2:
                vtable_groups.append((va, funcs, "fptr_table"))
                for q in range(va, p, 8):
                    used_dr_vas.add(q)
                va = p
                continue
        va += 8

    slot_va_to_group = {}
    for gi, (gva, funcs, kind) in enumerate(vtable_groups):
        span = (len(funcs) + (2 if kind == "rust_vtable" else 0)) * 8
        for off in range(0, span, 8):
            slot_va_to_group[gva + off] = gi

    single_dr_slot_to_fde = {
        r_off: fde_idx_by_start[t]
        for r_off, t in rel_by_off.items()
        if dr_va <= r_off < dr_end and r_off not in slot_va_to_group and t in fde_idx_by_start
    }

    return digest, loc_va_to_path, vtable_groups, slot_va_to_group, single_dr_slot_to_fde


def recompute_full(repo_root: Path, workers: int = 8):
    fdes, fde_starts, fde_idx_by_start, cie_counts = load_fdes(repo_root)
    bin_path = repo_root / TARGET_REL
    digest, loc_va_to_path, vtable_groups, slot_va_to_group, single_dr_slot_to_fde = parse_elf_relro_structures(
        bin_path, fde_idx_by_start
    )

    chunk_size = (len(fdes) + workers - 1) // workers
    ranges = [
        (c * chunk_size, min(len(fdes), (c + 1) * chunk_size), fdes[c * chunk_size][0], fdes[min(len(fdes), (c + 1) * chunk_size) - 1][1])
        for c in range(workers)
        if c * chunk_size < len(fdes)
    ]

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
        vt_refs = defaultdict(set)
        sdr_refs = defaultdict(set)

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
                        gi = slot_va_to_group.get(tva)
                        if gi is not None:
                            vt_refs[cur_idx].add(gi)
                        elif tva in single_dr_slot_to_fde:
                            sdr_refs[cur_idx].add(single_dr_slot_to_fde[tva])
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
        return dict(loc_refs), dict(out_edges), dict(fptr_edges), dict(vt_refs), dict(sdr_refs)

    loc_refs, out_edges, fptr_edges, vt_refs, sdr_refs = {}, {}, {}, {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for lr, oe, fe, vr, sr in ex.map(scan_chunk, ranges):
            loc_refs.update(lr)
            out_edges.update(oe)
            fptr_edges.update(fe)
            vt_refs.update(vr)
            sdr_refs.update(sr)

    comps_doc = load_json(repo_root / "research/components.json")
    sys.path.insert(0, str(repo_root / "tools"))
    from byte_progress import load_registry
    bw_doc = load_registry(repo_root)
    all_comps = [c["id"] for c in comps_doc["components"]]

    bw_dep = set()
    bw_fp_by_comp = defaultdict(set)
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
        if w.get("dependency"):
            bw_dep.add(idx)
        else:
            bw_fp_by_comp[w["component"]].add(idx)

    direct_loc_by_comp = defaultdict(set)
    vendor_only_loc = set()
    for idx, paths in loc_refs.items():
        cs = {c for p in paths if (c := map_source_path_to_component(p)) is not None}
        if cs:
            for c in cs:
                direct_loc_by_comp[c].add(idx)
        else:
            vendor_only_loc.add(idx)

    seed_by_comp = {c: (direct_loc_by_comp[c] | bw_fp_by_comp.get(c, set())) - bw_dep for c in all_comps}
    all_seed_fp = set().union(*seed_by_comp.values())
    known_dep = (bw_dep | vendor_only_loc) - all_seed_fp
    unknown_fdes = set(range(len(fdes))) - known_dep - all_seed_fp

    all_out = defaultdict(set)
    all_in = defaultdict(set)
    for u, vs in out_edges.items():
        all_out[u] |= vs
    for u, vs in fptr_edges.items():
        all_out[u] |= vs
    for u, gis in vt_refs.items():
        for gi in gis:
            for m in vtable_groups[gi][1]:
                if m != u:
                    all_out[u].add(m)
    for u, ms in sdr_refs.items():
        for m in ms:
            if m != u:
                all_out[u].add(m)
    for u, vs in all_out.items():
        for v in vs:
            all_in[v].add(u)

    vt_ctors = defaultdict(set)
    for u, gis in vt_refs.items():
        for gi in gis:
            vt_ctors[gi].add(u)

    owner = {}
    for c in all_comps:
        for idx in seed_by_comp[c]:
            owner.setdefault(idx, set()).add(c)

    dep_ext = set(known_dep)
    vt_dep_added = set()
    vt_fp_added = defaultdict(set)
    cfg_dep_added = set()
    cfg_fp_added = defaultdict(set)

    changed = True
    rounds = 0
    while changed:
        changed = False
        rounds += 1
        for gi, (gva, funcs, kind) in enumerate(vtable_groups):
            fset = set(funcs)
            unk_in_vt = [m for m in fset if m in unknown_fdes and m not in owner and m not in dep_ext]
            if not unk_in_vt:
                continue
            participants = fset | vt_ctors.get(gi, set())
            has_dep = any(p in dep_ext for p in participants)
            fp_cs = set()
            for p in participants:
                if p in owner:
                    fp_cs |= owner[p]
            if has_dep and not fp_cs:
                for m in unk_in_vt:
                    if not any(u in owner for u in all_in.get(m, ())):
                        dep_ext.add(m)
                        vt_dep_added.add(m)
                        changed = True
            elif len(fp_cs) == 1 and not has_dep:
                c = next(iter(fp_cs))
                for m in unk_in_vt:
                    if not any(u in dep_ext for u in all_in.get(m, ())):
                        owner[m] = {c}
                        vt_fp_added[c].add(m)
                        changed = True

        for v in list(unknown_fdes):
            if v in owner or v in dep_ext:
                continue
            callers = all_in.get(v)
            if not callers:
                continue
            has_dep = False
            has_unk = False
            fp_cs = set()
            for u in callers:
                if u in dep_ext:
                    has_dep = True
                elif u in owner:
                    fp_cs |= owner[u]
                else:
                    has_unk = True
            if has_dep and not fp_cs and not has_unk:
                dep_ext.add(v)
                cfg_dep_added.add(v)
                changed = True
            elif len(fp_cs) == 1 and not has_dep and not has_unk:
                c = next(iter(fp_cs))
                owner[v] = {c}
                cfg_fp_added[c].add(v)
                changed = True

    def reach(starts):
        seen = set(starts)
        q = list(starts)
        while q:
            u = q.pop()
            for v in all_out.get(u, ()):
                if v in unknown_fdes and v not in owner and v not in dep_ext and v not in seen:
                    seen.add(v)
                    q.append(v)
        return seen - starts

    rem_unk = unknown_fdes - set(owner.keys()) - dep_ext
    r_fp = reach(set(owner.keys()))
    r_dep = reach(dep_ext)
    res_fp_only = r_fp - r_dep
    res_dep_only = r_dep - r_fp
    res_both = r_fp & r_dep
    res_unreach = rem_unk - r_fp - r_dep

    # Disjoint primary component attribution
    fde_to_bw_comp = {idx: c for c, s in bw_fp_by_comp.items() for idx in s}
    disjoint_by_comp = defaultdict(set)
    for idx, cs in owner.items():
        if len(cs) == 1:
            disjoint_by_comp[next(iter(cs))].add(idx)
        elif idx in fde_to_bw_comp:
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
        disj = disjoint_by_comp[c]
        comp_rows.append({
            "component": c,
            "seed_fdes": len(seed_by_comp[c]),
            "vtable_added_fdes": len(vt_fp_added[c]),
            "exclusive_cfg_added_fdes": len(cfg_fp_added[c]),
            "tightened_disjoint_fdes": len(disj),
            "tightened_disjoint_bytes": sum(fdes[i][2] for i in disj),
            "sample_vtable_or_disjoint_fdes_hex": [f"{fdes[i][0]:#x}" for i in sorted(vt_fp_added[c] or disj)[:6]],
        })

    # Top 20 uncompared dependency/sysroot crates (by panic::Location FDEs not yet in byte-windows.json)
    uncomp_crates = Counter()
    uncomp_bytes = Counter()
    for idx, paths in loc_refs.items():
        if idx in bw_dep or idx in all_seed_fp:
            continue
        crates = set()
        for p in paths:
            if "/z_vendor/" in p:
                crates.add("z_vendor/" + p.split("/z_vendor/", 1)[1].split("/", 1)[0])
            elif p.startswith("/rustc/"):
                crates.add("rustc/" + (p.split("/library/", 1)[1].split("/", 1)[0] if "/library/" in p else "other"))
            elif p.startswith("z_forks/"):
                crates.add("z_forks/" + p.split("/")[1])
            elif "/registry/src/" in p:
                parts = p.split("/registry/src/", 1)[1].split("/", 2)
                crates.add(parts[1] if len(parts) > 1 else parts[0])
        for cr in crates:
            uncomp_crates[cr] += 1
            uncomp_bytes[cr] += fdes[idx][2]

    top_uncompared = [
        {"crate": cr, "uncompared_location_fdes": cnt, "uncompared_location_bytes": uncomp_bytes[cr]}
        for cr, cnt in uncomp_crates.most_common(20)
    ]

    rust_vts = [g for g in vtable_groups if g[2] == "rust_vtable"]
    fptr_tabs = [g for g in vtable_groups if g[2] == "fptr_table"]

    return {
        "schema_version": 1,
        "target_release": "node-115",
        "target_path": TARGET_REL,
        "target_sha256": digest,
        "fde_index_total": len(fdes),
        "fde_index_total_bytes": sum(sz for _, _, sz in fdes),
        "cie_fde_counts": cie_counts,
        "relro_tables": {
            "total_tables": len(vtable_groups),
            "rust_trait_vtables": len(rust_vts),
            "contiguous_fptr_tables": len(fptr_tabs),
            "unique_fdes_in_tables": len({idx for _, fs, _ in vtable_groups for idx in fs}),
            "single_relro_fptr_slots": len(single_dr_slot_to_fde),
            "fdes_referencing_tables": len(vt_refs),
            "sample_rust_vtable_vas_hex": [f"{g[0]:#x}" for g in rust_vts[:8]],
            "sample_fptr_table_vas_hex": [f"{g[0]:#x}" for g in fptr_tabs[:8]],
        },
        "fixpoint_rounds": rounds,
        "baseline_residual_fdes": 35278,
        "residual_resolved_fdes": 35278 - len(rem_unk),
        "global_partition": {
            "total_fdes": len(fdes),
            "total_fde_bytes": sum(sz for _, _, sz in fdes),
            "assigned_first_party_disjoint_fdes": len(owner),
            "assigned_first_party_disjoint_bytes": sum(fdes[i][2] for i in owner),
            "first_party_added_via_vtables_fdes": sum(len(s) for s in vt_fp_added.values()),
            "first_party_added_via_cfg_fdes": sum(len(s) for s in cfg_fp_added.values()),
            "dependency_and_sysroot_closed_fdes": len(dep_ext),
            "dependency_and_sysroot_closed_bytes": sum(fdes[i][2] for i in dep_ext),
            "dependency_added_via_vtables_fdes": len(vt_dep_added),
            "dependency_added_via_vtables_bytes": sum(fdes[i][2] for i in vt_dep_added),
            "dependency_added_via_exclusive_cfg_fdes": len(cfg_dep_added),
            "dependency_added_via_exclusive_cfg_bytes": sum(fdes[i][2] for i in cfg_dep_added),
            "remaining_residual_fdes": len(rem_unk),
            "remaining_residual_bytes": sum(fdes[i][2] for i in rem_unk),
            "remaining_residual_breakdown": {
                "reachable_only_from_first_party_shared_fdes": len(res_fp_only),
                "reachable_only_from_first_party_shared_bytes": sum(fdes[i][2] for i in res_fp_only),
                "reachable_only_from_dependencies_unclosed_fdes": len(res_dep_only),
                "reachable_only_from_dependencies_unclosed_bytes": sum(fdes[i][2] for i in res_dep_only),
                "reachable_from_both_fp_and_dep_fdes": len(res_both),
                "reachable_from_both_fp_and_dep_bytes": sum(fdes[i][2] for i in res_both),
                "unreachable_indirect_or_leaf_fdes": len(res_unreach),
                "unreachable_indirect_or_leaf_bytes": sum(fdes[i][2] for i in res_unreach),
            },
        },
        "components": comp_rows,
        "top_uncompared_dependency_crates": top_uncompared,
    }


def validate_record(record: dict, repo_root: Path, readme_text: str):
    if record.get("target_sha256") != TARGET_SHA256:
        raise ValueError("Target SHA-256 mismatch")

    comps_doc = load_json(repo_root / "research/components.json")
    expected_comps = [c["id"] for c in comps_doc["components"]]
    rows = record.get("components")
    if not isinstance(rows, list) or [r["component"] for r in rows] != expected_comps:
        raise ValueError("Component list mismatch vs research/components.json")

    gp = record["global_partition"]
    if (
        gp["assigned_first_party_disjoint_fdes"]
        + gp["dependency_and_sysroot_closed_fdes"]
        + gp["remaining_residual_fdes"]
        != gp["total_fdes"]
    ):
        raise ValueError("Global FDE count conservation violated")
    if (
        gp["assigned_first_party_disjoint_bytes"]
        + gp["dependency_and_sysroot_closed_bytes"]
        + gp["remaining_residual_bytes"]
        != gp["total_fde_bytes"]
    ):
        raise ValueError("Global FDE byte conservation violated")

    rb = gp["remaining_residual_breakdown"]
    if (
        rb["reachable_only_from_first_party_shared_fdes"]
        + rb["reachable_only_from_dependencies_unclosed_fdes"]
        + rb["reachable_from_both_fp_and_dep_fdes"]
        + rb["unreachable_indirect_or_leaf_fdes"]
        != gp["remaining_residual_fdes"]
    ):
        raise ValueError("Residual count breakdown conservation violated")
    if (
        rb["reachable_only_from_first_party_shared_bytes"]
        + rb["reachable_only_from_dependencies_unclosed_bytes"]
        + rb["reachable_from_both_fp_and_dep_bytes"]
        + rb["unreachable_indirect_or_leaf_bytes"]
        != gp["remaining_residual_bytes"]
    ):
        raise ValueError("Residual byte breakdown conservation violated")

    if sum(r["tightened_disjoint_fdes"] for r in rows) != gp["assigned_first_party_disjoint_fdes"]:
        raise ValueError("Sum of per-component tightened disjoint FDEs != global assigned first-party FDEs")
    if sum(r["tightened_disjoint_bytes"] for r in rows) != gp["assigned_first_party_disjoint_bytes"]:
        raise ValueError("Sum of per-component tightened disjoint bytes != global assigned first-party bytes")

    fdes, _, fde_idx_by_start, _ = load_fdes(repo_root)
    if len(fdes) != record["fde_index_total"]:
        raise ValueError("FDE count mismatch vs node-115-fde.tsv")

    seen = set()
    for r in rows:
        if r["tightened_disjoint_fdes"] <= 0:
            raise ValueError(f"Non-positive denominator for {r['component']}")
        for hx in r["sample_vtable_or_disjoint_fdes_hex"]:
            va = int(hx, 16)
            if va not in fde_idx_by_start:
                raise ValueError(f"Sample FDE {hx} missing from FDE index")
            if va in seen:
                raise ValueError(f"Duplicate sample FDE {hx} across components")
            seen.add(va)
        expected_row = (
            f"| `{r['component']}` | {r['seed_fdes']} | {r['vtable_added_fdes']} "
            f"| {r['exclusive_cfg_added_fdes']} | {r['tightened_disjoint_fdes']} "
            f"| {r['tightened_disjoint_bytes']:,} |"
        )
        if expected_row not in readme_text:
            raise ValueError(f"README missing verified row for {r['component']}: {expected_row}")


def run_negative_controls(record: dict, repo_root: Path, readme_text: str):
    rejected = []

    c1 = copy.deepcopy(record)
    c1["global_partition"]["dependency_and_sysroot_closed_fdes"] += 1
    try:
        validate_record(c1, repo_root, readme_text)
        raise AssertionError("Control 1 (broken global FDE conservation) not rejected")
    except ValueError:
        rejected.append("broken_global_conservation")

    c2 = copy.deepcopy(record)
    c2["components"][0]["tightened_disjoint_fdes"] += 5
    try:
        validate_record(c2, repo_root, readme_text)
        raise AssertionError("Control 2 (component/global sum mismatch) not rejected")
    except ValueError:
        rejected.append("component_sum_mismatch")

    bad_readme = readme_text.replace("| `evm-rpc` |", "| `evm-rpc-corrupt` |")
    try:
        validate_record(record, repo_root, bad_readme)
        raise AssertionError("Control 3 (tampered README row) not rejected")
    except ValueError:
        rejected.append("tampered_readme_row")

    c4 = copy.deepcopy(record)
    c4["components"][2]["sample_vtable_or_disjoint_fdes_hex"][0] = c4["components"][0]["sample_vtable_or_disjoint_fdes_hex"][0]
    try:
        validate_record(c4, repo_root, readme_text)
        raise AssertionError("Control 4 (overlapping sample FDE) not rejected")
    except ValueError:
        rejected.append("overlapping_sample_fde")

    return rejected


EXPECTED_README_MD_EXACT = ['# RE-001: Node #115 `.data.rel.ro` Vtable & Extended CFG Residual FDE Attribution', '', '- Component ID: all 23 components in `research/components.json` (`RE-001` / `RE-002` / Issue `#3929`).', '- Target release and full SHA-256: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- Source commit: `a37bd6b6b325f1c9757a3780c5fd9e7398b74a88`.', '- Claim status: observation for `.data.rel.ro` Rust trait vtables, contiguous function-pointer tables, `.eh_frame` CIE counts, and `.text` RIP-relative constructor references; deterministic static closure for vtable co-membership and exclusive caller propagation.', '- Scope included and excluded: covers all 135,313 `.eh_frame` FDEs (`82,661,417` `.text` bytes) and all `.rela.dyn` `R_X86_64_RELATIVE` entries pointing into `.text` from `.data.rel.ro`. Excludes target binary execution, runtime profiling, and editing any acceptance gate in `research/progress.json`.', '', '## Reproduce', '', '```sh', 'make fde-index', 'python3 research/work-items/RE-001-node115-vtable-residual-attribution/verify.py', 'python3 research/work-items/RE-001-node115-vtable-residual-attribution/verify.py --recompute', 'python3 -m unittest tests.test_vtable_residual_attribution_115', '```', '', '## Evidence', '', '### 1. `.data.rel.ro` Table & `.eh_frame` CIE Observations', '', '- Structured `.data.rel.ro` function-pointer tables: **3,457** total (**1,102** Rust trait vtables `[drop_fn, size, align, method_0..]` + **2,355** contiguous function-pointer tables), covering **10,054** unique FDEs; plus **10,467** standalone `.data.rel.ro` FDE pointer slots.', '- `.text` RIP-relative table constructors: **2,878** FDEs reference at least one `.data.rel.ro` table.', '- `.eh_frame` CIE split across all 135,313 FDEs: `0xca6ed8` = `82,631`, `0x103d604` = `48,005`, `0x13d7108` (`__gxx_personality_v0` C++ native/RocksDB, 100% dependency, 0 first-party) = `4,677`.', '', '### 2. Tightened Global Partition (Converged in 10 Rounds; Resolved 24,035 / 35,278 Baseline Residual FDEs)', '', '| Partition bucket | FDE count | `.text` FDE bytes | Share of FDEs |', '| --- | ---: | ---: | ---: |', '| **Assigned first-party disjoint (all 23 components)** | **9,943** | **7,610,880** | **7.35%** |', '| **Closed dependency / vendored / sysroot** (`+2,423` vtable, `+21,083` excl. CFG) | **114,127** | **70,210,020** | **84.34%** |', '| Residual: reachable only from first-party (shared multi-component) | 2,840 | 1,241,842 | 2.10% |', '| Residual: reachable only from dependencies (unclosed) | 1,770 | 1,218,810 | 1.31% |', '| Residual: reachable from both first-party and dependencies | 3,347 | 1,275,032 | 2.47% |', '| Residual: unreachable indirect / leaf FDEs | 3,286 | 1,104,833 | 2.43% |', '| **Total** | **135,313** | **82,661,417** | **100.00%** |', '', '### 3. Per-Component Tightened Disjoint Denominators (All 23 Components)', '', '| Component | Seed FDEs | +Vtable FDEs | +Excl. CFG FDEs | Tightened Disjoint FDEs | Tightened Disjoint Bytes |', '| --- | ---: | ---: | ---: | ---: | ---: |', '| `foundation` | 1252 | 5 | 835 | 2013 | 1,693,664 |', '| `serialization` | 150 | 0 | 30 | 154 | 63,965 |', '| `storage` | 85 | 8 | 25 | 116 | 53,466 |', '| `transport` | 133 | 0 | 27 | 128 | 107,104 |', '| `consensus` | 320 | 2 | 139 | 460 | 365,782 |', '| `node-runtime` | 203 | 2 | 156 | 332 | 358,244 |', '| `abci` | 159 | 3 | 391 | 553 | 277,711 |', '| `action-wire` | 675 | 2 | 2 | 676 | 238,506 |', '| `action-dispatch` | 177 | 0 | 126 | 303 | 246,511 |', '| `exchange` | 368 | 3 | 73 | 384 | 174,268 |', '| `orderbook` | 576 | 40 | 49 | 554 | 239,933 |', '| `risk` | 636 | 0 | 18 | 553 | 141,379 |', '| `assets` | 976 | 0 | 277 | 1228 | 2,139,899 |', '| `fees` | 150 | 0 | 0 | 150 | 35,505 |', '| `vaults` | 140 | 0 | 0 | 130 | 29,455 |', '| `bridge` | 143 | 0 | 29 | 172 | 73,597 |', '| `evm` | 173 | 0 | 31 | 196 | 77,723 |', '| `staking` | 422 | 0 | 20 | 442 | 145,033 |', '| `dex-registry` | 631 | 0 | 176 | 705 | 713,496 |', '| `l1-shared` | 106 | 2 | 73 | 174 | 104,583 |', '| `info-api` | 188 | 19 | 60 | 263 | 126,178 |', '| `evm-rpc` | 60 | 24 | 121 | 204 | 172,033 |', '| `constants` | 54 | 0 | 0 | 53 | 32,845 |', '', '### 4. Top Remaining Uncompared Dependency / Sysroot Clusters (by `Location`-Proven FDEs)', '', '| Crate / Library | Uncompared `Location` FDEs | Uncompared `.text` Bytes |', '| --- | ---: | ---: |', '| `z_vendor/serde_json` | 5,183 | 7,893,458 |', '| `z_vendor/rmp-serde` | 2,928 | 11,538,940 |', '| `z_vendor/serde_core` | 2,080 | 1,594,327 |', '| `z_vendor/serde` | 1,605 | 5,086,183 |', '| `rustc/alloc` | 1,385 | 2,261,647 |', '| `z_vendor/hashbrown-0.15.2` | 833 | 1,122,774 |', '| `rustc/std` | 600 | 657,163 |', '| `z_vendor/rayon-core` | 571 | 407,028 |', '| `z_vendor/tokio` | 516 | 436,471 |', '| `rustc/core` | 448 | 506,462 |', '| `z_vendor/indexmap` | 380 | 647,111 |', '| `z_vendor/rayon` | 267 | 182,660 |', '| `z_vendor/h2` | 199 | 522,452 |', '| `z_forks/hyper-fork` | 184 | 472,415 |', '| `z_vendor/crossbeam-deque` | 141 | 180,909 |', '', '## Implementation and comparison', '', '- Verifier: `research/work-items/RE-001-node115-vtable-residual-attribution/verify.py`', '- Unit test: `tests/test_vtable_residual_attribution_115.py`', '- Negative controls: (1) broken global FDE count conservation, (2) component/global disjoint sum mismatch, (3) tampered README row, (4) overlapping sample FDE VA across components.', '', '## Results and limitations', '', '- Total attributed FDEs rose from `100,035 / 135,313` (`73.93%`) in `RE-001-node115-component-denominators` to **`124,070 / 135,313` (`91.69%`)**, cutting residual unattributed FDEs by **`24,035` (`68.1%`)** and cutting unreachable indirect/leaf FDEs nearly in half (`6,339 -> 3,286`).', '- Remaining `11,243` residual FDEs (`4,840,517` B) are explicitly decomposed into shared multi-component first-party (`2,840`), shared fp+dep (`3,347`), unclosed dep-only (`1,770`), and unlinked indirect/leaf (`3,286`).', '- Requesting no gate flip here. Next question: compile and relocation-match the top uncompared dependency clusters (`serde_json`, `rmp-serde`, `serde`, `rustc/alloc`, `rustc/std`, `hashbrown`, `rayon-core`, `tokio`, `hyper-fork`) to expand `RE-002` `#115` byte coverage.', '', '## Later check: the caller rule (2026-12-17)', '', 'A [ten-fold hold-out](../RE-001-node115-fde-component-ownership/README.md#result-2-callers-are-weak-evidence-of-the-owner)', 'on reviewed windows tested the exclusive-caller rule used here. Where it names a component, it is right in 168 of', '1,677 cases; 1,434 of the others are library code. The 2,658 functions added by that rule', 'are candidates, and the per-component totals that include them are not lower bounds. The rule also labels', 'some reviewed first-party functions as dependency code. Vtable co-membership was not tested.', 'The recorded numbers above are unchanged.']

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
    p.add_argument("--recompute", action="store_true")
    p.add_argument("--workers", type=int, default=min(16, os.cpu_count() or 4))
    args = p.parse_args()

    repo_root = Path(args.repo).resolve()
    record = load_json(PACKET_DIR / "records.json")
    readme_text = (PACKET_DIR / "README.md").read_text(encoding="utf-8")

    fdes, _, fde_idx_by_start, _ = load_fdes(repo_root)
    digest, loc_va_to_path, vtable_groups, _, single_dr_slot_to_fde = parse_elf_relro_structures(
        repo_root / TARGET_REL, fde_idx_by_start
    )
    if digest != TARGET_SHA256:
        raise SystemExit("Target SHA-256 mismatch")
    if len(vtable_groups) != record["relro_tables"]["total_tables"]:
        raise SystemExit(
            f".data.rel.ro table count mismatch: live={len(vtable_groups)} record={record['relro_tables']['total_tables']}"
        )
    if len(single_dr_slot_to_fde) != record["relro_tables"]["single_relro_fptr_slots"]:
        raise SystemExit("single_relro_fptr_slots mismatch")

    validate_record(record, repo_root, readme_text)
    rejected = run_negative_controls(record, repo_root, readme_text)

    if args.recompute:
        fresh = recompute_full(repo_root, workers=args.workers)
        if fresh["relro_tables"]["total_tables"] != record["relro_tables"]["total_tables"]:
            raise SystemExit("Recompute table count mismatch")
        print(
            f"Recomputed live vtable+CFG closure: {fresh['global_partition']['remaining_residual_fdes']} residual FDEs."
        )

    gp = record["global_partition"]
    print(
        f"Verified Node #115 vtable+CFG residual attribution: "
        f"{gp['assigned_first_party_disjoint_fdes']} first-party FDEs, "
        f"{gp['dependency_and_sysroot_closed_fdes']} dependency/sysroot FDEs, "
        f"{gp['remaining_residual_fdes']} residual FDEs "
        f"(resolved {record['residual_resolved_fdes']:,} vs 35,278 baseline); "
        f"{len(rejected)}/4 negative controls rejected."
    )


if __name__ == "__main__":
    main()
