#!/usr/bin/env python3
"""RE-009 (#3910): match and verify rustc 1.95.0 ThinLTO rust-rocksdb 0.21.0 functions against node #115.

Dependency-tagged only (dependency vendored-crates, component storage). A function is
attributed to rocksdb when its symbol is in the rocksdb crate, has a rocksdb owner type, or is
drop glue instantiated over a rocksdb type. No first-party credit. Besides the relocation-qualified
byte comparison and the first-party Location gate, every named relocation binding must resolve
consistently: one destination per symbol across the census, or each differing destination is
itself an FDE whose bytes relocation-match the rebuilt body of that symbol (per-CGU local copy).
"""
import argparse
import bisect
from collections import Counter
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / "artifacts/node/115/hl-node").is_file() and (p / "tools/byte_progress.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-009-i3910-rocksdb-crate-census"
WINDOW_PREFIX = "node115-i3910-rocks-"
MIN_BYTES = 48
MIN_UNMASKED_BYTES = 36

ROCKSDB_META = ("vendored-crates:rocksdb", "rocksdb", "0.21.0", "Apache-2.0")

FIRST_PARTY_PREFIXES = (
    "base/", "l1/", "node/", "db/", "net_utils/", "info_server/",
    "evm_rpc/", "global_constants/", "bincode_fork/",
)

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, relaxation_bytes  # noqa: E402
from census_evidence import is_target_disassembly, own_placements, owned_repeat_extents  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    if not sym.startswith("_ZN") or "hl_rocks_probe" in sym:
        return None
    if sym.startswith("_ZN7rocksdb"):
        return ROCKSDB_META
    if sym.startswith("_ZN4core3ptr") and "drop_in_place$LT$" in sym and "rocksdb.." in sym:
        return ROCKSDB_META
    m_lt = re.match(r"^_ZN\d+_\$LT\$([^$]+)", sym)
    if m_lt and m_lt.group(1).startswith("rocksdb.."):
        return ROCKSDB_META
    return None


def is_first_party_location(loc: str) -> bool:
    if "/home/ubuntu/hl/" in loc and "z_vendor/" not in loc:
        return True
    return loc.startswith(FIRST_PARTY_PREFIXES)


def object_functions_xindex(obj: bytes):
    if obj[:4] != b"\x7fELF":
        return
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    sh0 = struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = sh0[6]
    shs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    symtab_idx = next(i for i, s in enumerate(shs) if s[1] == 2)
    sym_sh = shs[symtab_idx]
    str_sh = shs[sym_sh[6]]
    shndx_arr = None
    for s in shs:
        if s[1] == 18:
            cnt = s[5] // 4
            shndx_arr = struct.unpack_from(f"<{cnt}I", obj, s[4])
            break
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}
    sec_syms = {}
    nsyms = sym_sh[5] // 24

    def symbol_name(idx):
        st_name = struct.unpack_from("<I", obj, sym_sh[4] + idx * 24)[0]
        off = str_sh[4] + st_name
        return obj[off:obj.index(b"\x00", off)].decode("utf-8", "replace")

    for idx in range(nsyms):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", obj, sym_sh[4] + idx * 24)
        if st_size == 0 or (st_info & 0xF) != 2:
            continue
        sec_i = shndx_arr[idx] if st_shndx == 0xFFFF and shndx_arr is not None else st_shndx
        if sec_i == 0 or sec_i >= e_shnum or st_value != 0 or st_size != shs[sec_i][5]:
            continue
        off = str_sh[4] + st_name
        name = obj[off:obj.index(b"\x00", off)].decode("utf-8", "replace")
        sec_syms.setdefault(sec_i, []).append(name)
    for sec_i, names in sec_syms.items():
        sh = shs[sec_i]
        if (sh[2] & 0x4) == 0:
            continue
        body = obj[sh[4]:sh[4] + sh[5]]
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, pos)
                rels.append((r_off, r_info & 0xFFFFFFFF, r_add, symbol_name(r_info >> 32)))
        yield names, body, rels


def load_node115_elf(data: bytes):
    secs = {s["name"]: s for s in sections(data)}
    text, ro, dr, rd = secs[".text"], secs[".rodata"], secs[".data.rel.ro"], secs[".rela.dyn"]
    ro_va, ro_off, ro_end = ro["address"], ro["offset"], ro["address"] + ro["size"]
    dr_va, dr_off, dr_end = dr["address"], dr["offset"], dr["address"] + dr["size"]
    rel_map = {}
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_off] = r_add
    loc_by_va = {}
    for off_va, ptr in rel_map.items():
        if dr_va <= off_va <= dr_end - 24 and ro_va <= ptr < ro_end:
            flen, line, col = struct.unpack_from("<QII", data, dr_off + (off_va - dr_va) + 8)
            if 6 <= flen <= 260 and 1 <= line <= 500000 and 1 <= col <= 5000 and ptr + flen <= ro_end:
                raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
                if raw.endswith(b".rs") and all(32 <= b < 127 for b in raw):
                    loc_by_va[off_va] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f["start"]: f["end"] for f in fdes if f["section"] == ".text"}
    return text, loc_by_va, fdes, fde_by_start


def check_location_proof(data: bytes, text: dict, loc_by_va: dict, start: int, relocations: list):
    t_va, t_off = text["address"], text["offset"]
    locs = []
    for r in relocations:
        if r.get("kind", r.get("type")) == 2:
            disp = struct.unpack_from("<i", data, t_off + (start - t_va) + r["offset"])[0]
            target_va = start + r["offset"] + disp - r["addend"]
            loc = loc_by_va.get(target_va)
            if loc is not None:
                if is_first_party_location(loc):
                    return None
                locs.append(loc)
    return sorted(set(locs))


def registered_inputs(registry, placements):
    """Reconstruct the exact input references for our sole, already placed FDEs."""
    sole = owned_repeat_extents(ROOT, registry, WINDOW_PREFIX)
    inputs = {}
    for owner in registry["windows"]:
        s, e = owner["start"], owner["end"]
        if (not owner["id"].startswith(WINDOW_PREFIX)
                or owner["target"] != "node115" or owner["component"] != "storage"
                or owner["dependency"] != "vendored-crates"
                or sole.get((s, e)) != owner["target_body_sha256"]):
            continue
        prior = owner.get("prior_candidate", {})
        original = prior.get("prior_candidate", {})
        if original.get("evidence") != f"{PACKET_REL}/census.json":
            continue
        identity = ("id", "start", "end", "target", "component", "dependency", "target_body_sha256")
        if any(r.get(k) != owner[k] for r in (prior, original) for k in identity):
            continue
        # own_placements also returns unregistered repeat measurements.
        # Those can establish an extent but cannot authenticate a build
        # referenced by db-ffi/inputs.json. Check both report pins here.
        if any((ROOT / r["evidence"], r["id"], s, e, r["source"]["body_sha256"])
               not in placements or sha((ROOT / r["evidence"]).read_bytes())
               != registry["evidence_sha256"].get(r["evidence"]) for r in (owner, prior)):
            continue
        path = (ROOT / owner["evidence"]).with_name("inputs.json")
        row = {k: owner[k] for k in ("id", "start", "end", "dependency")}
        for role, r in (("prior", prior), ("object", original)):
            row[role] = {k: r[k] for k in ("source", "relocations")}
        inputs[(path, owner["id"])] = json.dumps(row, sort_keys=True)
    return inputs


def load_occupied_intervals():
    intervals = []
    bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    inputs = registered_inputs(bw, placements)
    for w in bw["windows"]:
        if w.get("target") != "node115" or w.get("id", "").startswith(WINDOW_PREFIX):
            continue
        intervals.append((w["start"], w["end"]))
    wi_root = ROOT / "research/work-items"
    for p in sorted(wi_root.glob("*/*.json")):
        if p.parent.name == HERE.name or p.name == "licenses.json":
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        rows = None
        if isinstance(d, dict):
            for key in ("windows", "entries", "records", "matches"):
                if isinstance(d.get(key), list) and d[key] and isinstance(d[key][0], dict):
                    rows = d[key]
                    break
        elif isinstance(d, list) and d and isinstance(d[0], dict):
            rows = d
        if not rows:
            continue
        for w in rows:
            if is_target_disassembly(w):
                continue
            s = w.get("start", w.get("start_va"))
            e = w.get("end", w.get("end_va"))
            if s is None or e is None:
                continue
            if isinstance(s, str):
                s = int(s, 16) if s.startswith("0x") else int(s)
            if isinstance(e, str):
                e = int(e, 16) if e.startswith("0x") else int(e)
            if isinstance(s, int) and isinstance(e, int) and e > s:
                digest_val = w.get("source_body_sha256", w.get("sha256", w.get("target_body_sha256")))
                if (p, w.get("id"), s, e, digest_val) in placements:
                    continue
                key = (p, w.get("id"))
                if key in inputs and json.dumps(w, sort_keys=True) == inputs[key]:
                    del inputs[key]
                    continue
                intervals.append((s, e))
    intervals.sort()
    merged = []
    for s, e in intervals:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps_any(merged, s: int, e: int) -> bool:
    idx = bisect.bisect_right(merged, (s, float("inf")))
    if idx > 0 and merged[idx - 1][1] > s:
        return True
    if idx < len(merged) and merged[idx][0] < e:
        return True
    return False


def parse_templates_from_deps(deps_dir: Path):
    objs = sorted(deps_dir.glob("*.rcgu.o"))
    if not objs:
        raise SystemExit(f"No .rcgu.o files found in {deps_dir}")
    templates = {}
    callee_bodies = {}
    for obj_p in objs:
        obj = obj_p.read_bytes()
        for names, body, rels in object_functions_xindex(obj):
            for n in names:
                callee_bodies.setdefault(re.sub(r"\.llvm\.\d+$", "", n), []).append((body, [
                    {"offset": r_off, "width": 4, "kind": r_typ, "addend": r_add}
                    for r_off, r_typ, r_add, _ in rels if r_typ in (2, 4, 9, 41, 42)]))
            sym = next((n for n in names if classify_symbol(n) is not None), None)
            if not sym or len(body) < MIN_BYTES:
                continue
            rel_dicts = []
            masked = set()
            valid = True
            for r_off, r_typ, r_add, r_sym in rels:
                if r_typ in (2, 4, 9, 19, 22, 23, 41, 42):
                    w = 4
                else:
                    valid = False
                    break
                rel_dicts.append({"offset": r_off, "width": w, "kind": r_typ, "addend": r_add, "symbol": r_sym})
                lo = max(0, r_off - 4) if r_typ in (19, 22, 41, 42) else r_off
                hi = min(len(body), r_off + 12) if r_typ == 19 else min(len(body), r_off + w)
                masked.update(range(lo, hi))
            if not valid:
                continue
            if len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
                continue
            rel_dicts.sort(key=lambda r: (r["offset"], r["kind"], r["addend"]))
            reloc_symbols = [r.pop("symbol") for r in rel_dicts]
            mb = bytearray(body)
            for k in masked:
                mb[k] = 0
            rel_key = tuple((r["offset"], r["width"], r["kind"], r["addend"]) for r in rel_dicts)
            key = (len(body), bytes(mb), rel_key)
            if key not in templates:
                dep, crate, ver, lic = classify_symbol(sym)
                templates[key] = {
                    "symbol": re.sub(r"\.llvm\.\d+$", "", sym),
                    "dependency": dep,
                    "crate": crate,
                    "crate_version": ver,
                    "license": lic,
                    "body": body,
                    "relocations": rel_dicts,
                    "reloc_symbols": reloc_symbols,
                    "masked": masked,
                }
    return templates, callee_bodies


def binding_destination(data, text, start, rel):
    off = text["offset"] + (start - text["address"]) + rel["offset"]
    disp = struct.unpack_from("<i", data, off)[0]
    return start + rel["offset"] + disp - rel["addend"]


def is_named(sym):
    return bool(sym) and not sym.startswith(".L") and "anon." not in sym


def classify_bindings(data, text, records, callee_bodies, fde_by_start):
    dests = {}
    for r in records:
        for b in r["bindings"]:
            if is_named(b["symbol"]):
                dests.setdefault(b["symbol"], set()).add(b["destination"])
    t_va, t_off = text["address"], text["offset"]
    for r in records:
        for b in r["bindings"]:
            if not is_named(b["symbol"]):
                b["status"] = "section-local"
            elif len(dests[b["symbol"]]) == 1:
                b["status"] = "consistent"
            else:
                d = b["destination"]
                ok = False
                for body, rels in callee_bodies.get(re.sub(r"\.llvm\.\d+$", "", b["symbol"]), []):
                    if fde_by_start.get(d) != d + len(body):
                        continue
                    tgt = data[t_off + (d - t_va):t_off + (d - t_va) + len(body)]
                    try:
                        if compare(body, tgt, rels)["relocation_qualified"]:
                            ok = True
                            break
                    except Exception:
                        continue
                if not ok:
                    return r
                b["status"] = "local-copy"
    return None


def resolve_relocations(body: bytes, tgt: bytes, rels: list):
    out = []
    for r in rels:
        rc = dict(r)
        k = r["kind"]
        if k in (19, 22):
            found = None
            for rn in TLS_RELAXATIONS:
                if relaxation_bytes(body, tgt, r["offset"], k, rn) is not None:
                    found = rn
                    break
            if not found:
                return None
            rc["relaxation"] = found
        elif k in (41, 42):
            for rn in RELAXATIONS:
                if relaxation_bytes(body, tgt, r["offset"], k, rn) is not None:
                    rc["relaxation"] = rn
                    break
        out.append(rc)
    return out


def build_delta(records, bodies_sha: str, census_sha: str):
    windows = []
    for idx, r in enumerate(records):
        windows.append({
            "id": r["id"],
            "label": f"{r['crate']} ({r['crate_version']}) {r['source_symbol'][:96]}",
            "component": "storage",
            "dependency": "vendored-crates",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/bodies.bin",
                "encoding": "binary",
                "offset": r["source_offset"],
                "length": r["bytes"],
                "body_sha256": r["source_body_sha256"],
            },
            "source_kind": "published-crate rebuild",
            "boundary_basis": (
                f"Complete .eh_frame .text FDE matched to rustc 1.95.0 workspace ThinLTO "
                f"unmodified crates.io {r['crate']} {r['crate_version']} with PIE .data.rel.ro Location gate"
            ),
            "evidence": f"{PACKET_REL}/census.json",
            "relocations": (
                {
                    "path": f"{PACKET_REL}/census.json",
                    "pointer": ["records", idx, "relocations"],
                }
                if r["relocations"]
                else None
            ),
        })
    return {
        "schema_version": 1,
        "issue": 3910,
        "packet": PACKET_REL,
        "target_sha256": TARGET_SHA256,
        "evidence_sha256": {
            f"{PACKET_REL}/census.json": census_sha,
            f"{PACKET_REL}/bodies.bin": bodies_sha,
        },
        "windows": windows,
    }


def generate(deps_dir: Path, delta_path: Path | None):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit("Target binary SHA-256 mismatch")
    text, loc_by_va, fdes, _ = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals()
    templates, callee_bodies = parse_templates_from_deps(deps_dir)
    fde_all = {f["start"]: f["end"] for f in fdes if f["section"] == ".text"}

    fdes_by_len = {}
    for f in fdes:
        if f["section"] != ".text":
            continue
        s, e = f["start"], f["end"]
        if e - s < MIN_BYTES or overlaps_any(occupied, s, e):
            continue
        fdes_by_len.setdefault(e - s, []).append((s, e))

    matched = {}
    rejected_loc = 0
    for tpl in templates.values():
        body = tpl["body"]
        sz = len(body)
        cands = fdes_by_len.get(sz)
        if not cands:
            continue
        unmasked_idx = [i for i in range(sz) if i not in tpl["masked"]]
        step = max(1, len(unmasked_idx) // 16)
        probe = [(unmasked_idx[k], body[unmasked_idx[k]]) for k in range(0, len(unmasked_idx), step)]
        for s, e in cands:
            if s in matched:
                continue
            off = t_off + (s - t_va)
            tgt = data[off:off + sz]
            if any(tgt[i] != b for i, b in probe):
                continue
            adj_rels = resolve_relocations(body, tgt, tpl["relocations"])
            if adj_rels is None:
                continue
            try:
                res = compare(body, tgt, adj_rels)
            except Exception:
                continue
            if not res["relocation_qualified"]:
                continue
            locs = check_location_proof(data, text, loc_by_va, s, adj_rels)
            if locs is None:
                rejected_loc += 1
                continue
            matched[s] = (s, e, tpl, adj_rels, res, locs, sha(tgt))

    rows = sorted(matched.values(), key=lambda x: x[0])
    for i in range(1, len(rows)):
        if rows[i][0] < rows[i - 1][1]:
            raise SystemExit(f"Internal overlap at {rows[i][0]:#x}")

    bodies_buf = bytearray()
    body_index = {}
    records = []
    by_crate_w = Counter()
    by_crate_b = Counter()
    tls_windows = 0
    loc_proven_w = 0
    raw_equal_w = 0
    for s, e, tpl, adj_rels, res, locs, tsha in rows:
        body = tpl["body"]
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        nbytes = e - s
        by_crate_w[tpl["crate"]] += 1
        by_crate_b[tpl["crate"]] += nbytes
        if locs:
            loc_proven_w += 1
        if any("relaxation" in r for r in adj_rels):
            tls_windows += 1
        if res["raw_equal"]:
            raw_equal_w += 1
        records.append({
            "id": f"{WINDOW_PREFIX}{s:x}",
            "target": "node115",
            "component": "storage",
            "dependency": "vendored-crates",
            "dependency_identity": tpl["dependency"],
            "crate": tpl["crate"],
            "crate_version": tpl["crate_version"],
            "license": tpl["license"],
            "source_kind": "published-crate rebuild",
            "start": s,
            "end": e,
            "bytes": nbytes,
            "raw_equal": res["raw_equal"],
            "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_qualified": True,
            "target_body_sha256": tsha,
            "source_symbol": tpl["symbol"],
            "source_body_sha256": bsha,
            "source_offset": boff,
            "source_body_len": blen,
            "relocations": adj_rels,
            "bindings": [
                {"offset": rel["offset"], "symbol": sym_name, "destination": binding_destination(data, text, s, rel)}
                for rel, sym_name in zip(adj_rels, tpl["reloc_symbols"])
                if rel["kind"] in (2, 4, 9, 41, 42)
            ],
            "locations": locs,
        })
    bad = classify_bindings(data, text, records, callee_bodies, fde_all)
    if bad is not None:
        raise SystemExit(f"Inconsistent relocation binding in {bad[id]}")

    bodies_bytes = bytes(bodies_buf)
    (HERE / "bodies.bin").write_bytes(bodies_bytes)
    total_bytes = sum(r["bytes"] for r in records)
    raw_bytes = sum(r["raw_equal_bytes"] for r in records)
    doc = {
        "schema_version": 1,
        "target": TARGET,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
        "profile": "opt-level=3, overflow-checks=true, lto=thin, edition 2024 bin, tikv-jemallocator=0.6.0 global allocator, rocksdb 0.21.0 (librocksdb-sys 0.11.0+8.1.1) default features",
        "component": "storage",
        "dependency": "vendored-crates",
        "window_prefix": WINDOW_PREFIX,
        "window_count": len(records),
        "raw_equal_windows": raw_equal_w,
        "tls_relaxed_windows": tls_windows,
        "location_proven_windows": loc_proven_w,
        "rejected_first_party_location": rejected_loc,
        "total_bytes": total_bytes,
        "raw_equal_bytes": raw_bytes,
        "unique_bodies": len(body_index),
        "bodies_sha256": sha(bodies_bytes),
        "by_crate": {
            c: {"windows": by_crate_w[c], "bytes": by_crate_b[c]}
            for c in sorted(by_crate_w)
        },
        "records": records,
    }
    census_bytes = (json.dumps(doc, indent=2) + "\n").encode()
    (HERE / "census.json").write_bytes(census_bytes)
    print(
        f"Generated {len(records)} pure-vendor FDEs ({total_bytes:,} B, "
        f"{raw_bytes:,} raw-equal, {raw_equal_w} raw-equal FDEs, "
        f"{tls_windows} TLS-relaxed, {loc_proven_w} Location-proven, "
        f"rejected_1p={rejected_loc})"
    )
    for c, info in doc["by_crate"].items():
        print(f"  {c:20s}: {info['windows']:4d} FDEs, {info['bytes']:8,d} B")
    if delta_path:
        delta = build_delta(records, sha(bodies_bytes), sha(census_bytes))
        delta_path.parent.mkdir(parents=True, exist_ok=True)
        delta_path.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        print("Wrote delta:", delta_path, f"({len(delta['windows'])} windows)")


def verify():
    data = (ROOT / TARGET).read_bytes()
    assert sha(data) == TARGET_SHA256
    doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes()
    assert doc["target_sha256"] == TARGET_SHA256
    assert sha(bodies) == doc["bodies_sha256"]
    text, loc_by_va, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals()

    recs = doc["records"]
    assert len(recs) == doc["window_count"]
    seen_ids = set()
    prev_end = -1
    total_b = raw_b = 0
    dest_by_symbol = {}
    for r in recs:
        s, e = r["start"], r["end"]
        assert r["id"].startswith(WINDOW_PREFIX) and r["id"] not in seen_ids
        seen_ids.add(r["id"])
        assert s >= prev_end, f"overlap at {hex(s)}"
        prev_end = e
        assert fde_by_start.get(s) == e, f"not exact FDE at {hex(s)}"
        assert not overlaps_any(occupied, s, e), f"occupied overlap at {hex(s)}"
        assert r["dependency"] == "vendored-crates" and r["component"] == "storage"
        assert classify_symbol(r["source_symbol"]) is not None
        body = bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        assert len(body) == e - s == r["bytes"]
        assert sha(body) == r["source_body_sha256"]
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        assert sha(tgt) == r["target_body_sha256"]
        res = compare(body, tgt, r["relocations"])
        assert res["relocation_qualified"]
        assert res["raw_equal_bytes"] == r["raw_equal_bytes"]
        locs = check_location_proof(data, text, loc_by_va, s, r["relocations"])
        assert locs is not None and locs == r["locations"]
        for b in r["bindings"]:
            rel = next(x for x in r["relocations"] if x["offset"] == b["offset"])
            assert binding_destination(data, text, s, rel) == b["destination"], f"binding moved at {hex(s)}"
            assert b["status"] in ("consistent", "local-copy", "section-local")
            if b["status"] == "local-copy":
                assert fde_by_start.get(b["destination"]) is not None, f"local copy is not an FDE start at {hex(s)}"
            dest_by_symbol.setdefault((b["symbol"], b["status"]), set()).add(b["destination"])
        total_b += r["bytes"]
        raw_b += res["raw_equal_bytes"]
    assert total_b == doc["total_bytes"] and raw_b == doc["raw_equal_bytes"]
    for (sym_name, status), ds in dest_by_symbol.items():
        if status == "consistent":
            assert len(ds) == 1, f"consistent binding {sym_name} has {len(ds)} destinations"
    print(f"bindings: {sum(len(r['bindings']) for r in recs)} checked, statuses {dict(Counter(b['status'] for r in recs for b in r['bindings']))}")
    print(f"VERIFIED: {len(recs)} FDEs, {total_b:,} B ({raw_b:,} raw-equal), 0 overlaps, 0 first-party leaks.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--delta", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.generate:
        generate(args.generate, args.delta)
    else:
        verify()


if __name__ == "__main__":
    main()
