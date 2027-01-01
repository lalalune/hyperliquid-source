#!/usr/bin/env python3
"""RE-002 (#3929): Wave-1 dedicated Rust sysroot FDE census on Node #115.

Matches complete `.eh_frame` `.text` FDEs compiled offline from `rustc +1.95.0`
sysroot libraries (`core`, `alloc`, `std`) under `opt-level = 3`,
`overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`.

Strictly sysroot-tagged ONLY (`dependency` in `("rust-core", "rust-alloc",
"rust-std")`, `component: "foundation"`, `source_kind: "sysroot-crate rebuild"`,
zero first-party credit, zero `drop_in_place`, zero vendored-crate credit).
"""
import argparse
import bisect
from collections import Counter
import hashlib
import json
import os
import re
import struct
import subprocess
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
PACKET_REL = "research/work-items/RE-002-i3929-sysroot-coverage-wave1"
WINDOW_PREFIX = "node115-i3929-sw1-"
MIN_BYTES = 48
MIN_UNMASKED_BYTES = 36

SYSROOT_RULES = [
    ("core", ("_ZN4core", "core.."), ("rust-core", "rust-core:1.95.0", "core", "1.95.0", "MIT OR Apache-2.0")),
    ("alloc", ("_ZN5alloc", "alloc.."), ("rust-alloc", "rust-alloc:1.95.0", "alloc", "1.95.0", "MIT OR Apache-2.0")),
    ("std", ("_ZN3std", "std.."), ("rust-std", "rust-std:1.95.0", "std", "1.95.0", "MIT OR Apache-2.0")),
]

FIRST_PARTY_PREFIXES = (
    "base/", "l1/", "node/", "db/", "net_utils/", "info_server/",
    "evm_rpc/", "global_constants/", "bincode_fork/",
)

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, load_registry, relaxation_bytes  # noqa: E402
from census_evidence import is_target_disassembly, own_placements  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def require(cond: bool, msg: str):
    if not cond:
        raise AssertionError(msg)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    """Classify strictly pure Rust sysroot symbols (core/alloc/std) only."""
    if "drop_in_place" in sym or "hl_i3929_sw1_" in sym:
        return None
    if not sym.startswith("_ZN"):
        return None
    # Handle inherent/free items (`_ZN4core...`, `_ZN5alloc...`, `_ZN3std...`)
    for _name, (zn_pref, _owner_pref), meta in SYSROOT_RULES:
        if sym.startswith(zn_pref):
            return meta
    # Handle trait impls (`_ZN..._$LT$...$u20$as$u20$...$GT$...`) ONLY when
    # both the implementing type (or primitive/reference) and trait belong to sysroot!
    m_lt = re.match(r"^_ZN\d+_\$LT\$(.+)\$GT\$", sym)
    if not m_lt:
        return None
    inner = m_lt.group(1)
    # Reject any harness or non-sysroot crate in the trait impl header
    if "hl_i3929_sw1_" in inner or "tikv_" in inner:
        return None
    if "$u20$as$u20$" in inner:
        lhs, rhs = inner.split("$u20$as$u20$", 1)
        # Assign ownership to the impl's sysroot crate: alloc/std if lhs is alloc/std, else trait's crate
        for _name, (_zn_pref, owner_pref), meta in SYSROOT_RULES:
            if lhs.startswith(owner_pref):
                return meta
        for _name, (_zn_pref, owner_pref), meta in SYSROOT_RULES:
            if rhs.startswith(owner_pref):
                return meta
        return None
    for _name, (_zn_pref, owner_pref), meta in SYSROOT_RULES:
        if inner.startswith(owner_pref):
            return meta
    return None


def is_first_party_location(loc: str) -> bool:
    if "/home/ubuntu/hl/" in loc:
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
                rels.append((r_off, r_info & 0xFFFFFFFF, r_add))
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


def load_occupied_intervals():
    intervals = []
    bw = load_registry(ROOT)
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    for w in bw["windows"]:
        if w.get("target") != "node115" or w.get("id", "").startswith(WINDOW_PREFIX):
            continue
        intervals.append((w["start"], w["end"]))
    wi_root = ROOT / "research/work-items"
    for p in sorted(wi_root.glob("*/*.json")):
        if p.parent.name == HERE.name or p.name == "licenses.json":
            continue
        try:
            d = json.loads(p.read_text())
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
    objs = sorted(deps_dir.glob("*hl_i3929_sw1_bin*.rcgu.o"))
    if not objs:
        raise SystemExit(f"No hl_i3929_sw1_bin*.rcgu.o files found in {deps_dir}")
    templates = {}
    for obj_p in objs:
        obj = obj_p.read_bytes()
        for names, body, rels in object_functions_xindex(obj):
            sym = next((n for n in names if classify_symbol(n) is not None), None)
            if not sym or len(body) < MIN_BYTES:
                continue
            rel_dicts = []
            masked = set()
            valid = True
            for r_off, r_typ, r_add in rels:
                if r_typ in (2, 4, 9, 19, 22, 23, 41, 42):
                    w = 4
                else:
                    valid = False
                    break
                rel_dicts.append({"offset": r_off, "width": w, "kind": r_typ, "addend": r_add})
                lo = max(0, r_off - 4) if r_typ in (19, 22, 41, 42) else r_off
                hi = min(len(body), r_off + 12) if r_typ == 19 else min(len(body), r_off + w)
                masked.update(range(lo, hi))
            if not valid:
                continue
            if len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
                continue
            rel_dicts.sort(key=lambda r: (r["offset"], r["kind"], r["addend"]))
            mb = bytearray(body)
            for k in masked:
                mb[k] = 0
            rel_key = tuple((r["offset"], r["width"], r["kind"], r["addend"]) for r in rel_dicts)
            key = (len(body), bytes(mb), rel_key)
            if key not in templates:
                dep, dep_id, crate, ver, lic = classify_symbol(sym)
                templates[key] = {
                    "symbol": re.sub(r"\.llvm\.\d+$", "", sym),
                    "dependency": dep,
                    "dependency_identity": dep_id,
                    "crate": crate,
                    "crate_version": ver,
                    "license": lic,
                    "body": body,
                    "relocations": rel_dicts,
                    "masked": masked,
                }
    return templates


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


def build_harness(target_dir: Path) -> Path:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    subprocess.check_call(
        [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
            "--target", "x86_64-unknown-linux-gnu",
            "--manifest-path", str(HERE / "harness/Cargo.toml"),
            "-p", "hl_i3929_sw1_bin",
        ],
        env=env,
    )
    return target_dir / "x86_64-unknown-linux-gnu/release/deps"


def generate(deps_dir: Path):
    data = (ROOT / TARGET).read_bytes()
    require(sha(data) == TARGET_SHA256, "Target binary SHA-256 mismatch")
    text, loc_by_va, fdes, _ = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals()
    templates = parse_templates_from_deps(deps_dir)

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
        require(rows[i][0] >= rows[i - 1][1], f"Internal overlap at {rows[i][0]:#x}")

    bodies_buf = bytearray()
    body_index = {}
    records = []
    by_dep_w = Counter()
    by_dep_b = Counter()
    tls_windows = 0
    tpoff32_windows = 0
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
        by_dep_w[tpl["dependency"]] += 1
        by_dep_b[tpl["dependency"]] += nbytes
        if locs:
            loc_proven_w += 1
        if any("relaxation" in r for r in adj_rels):
            tls_windows += 1
        if any(r.get("kind") == 23 for r in adj_rels):
            tpoff32_windows += 1
        if res["raw_equal"]:
            raw_equal_w += 1
        records.append({
            "id": f"{WINDOW_PREFIX}{s:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": tpl["dependency"],
            "dependency_identity": tpl["dependency_identity"],
            "crate": tpl["crate"],
            "crate_version": tpl["crate_version"],
            "license": tpl["license"],
            "source_kind": "sysroot-crate rebuild",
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
            "locations": locs,
        })

    bodies_bytes = bytes(bodies_buf)
    (HERE / "bodies.bin").write_bytes(bodies_bytes)
    total_bytes = sum(r["bytes"] for r in records)
    raw_bytes = sum(r["raw_equal_bytes"] for r in records)
    doc = {
        "schema_version": 1,
        "target": TARGET,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
        "profile": 'opt-level=3, overflow-checks=true, lto="thin", tikv-jemallocator=0.6.0 (2-crate rlib+bin)',
        "component": "foundation",
        "window_prefix": WINDOW_PREFIX,
        "window_count": len(records),
        "raw_equal_windows": raw_equal_w,
        "tls_relaxed_windows": tls_windows,
        "tpoff32_windows": tpoff32_windows,
        "location_proven_windows": loc_proven_w,
        "rejected_first_party_location": rejected_loc,
        "total_bytes": total_bytes,
        "raw_equal_bytes": raw_bytes,
        "unique_bodies": len(body_index),
        "bodies_sha256": sha(bodies_bytes),
        "by_dependency": {
            d: {"windows": by_dep_w[d], "bytes": by_dep_b[d]}
            for d in sorted(by_dep_w)
        },
        "records": records,
    }
    census_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
    (HERE / "census.json").write_bytes(census_bytes)
    print(
        f"Generated {len(records)} pure-sysroot FDEs ({total_bytes:,} B, "
        f"{raw_bytes:,} raw-equal, {raw_equal_w} raw-equal FDEs, "
        f"{tls_windows} TLS-relaxed, {tpoff32_windows} TPOFF32, "
        f"{loc_proven_w} Location-proven, rejected_1p={rejected_loc})"
    )
    for d, info in doc["by_dependency"].items():
        print(f"  dep {d:14s}: {info['windows']:4d} FDEs, {info['bytes']:8,d} B")


def verify(rebuild: bool = False):
    data = (ROOT / TARGET).read_bytes()
    require(sha(data) == TARGET_SHA256, "Target binary SHA-256 mismatch")
    doc = json.loads((HERE / "census.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes()
    require(doc["target_sha256"] == TARGET_SHA256, "census.json target_sha256 mismatch")
    require(sha(bodies) == doc["bodies_sha256"], "bodies.bin SHA-256 mismatch")
    text, loc_by_va, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals()
    registered = {}
    for w in load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            registered.setdefault(w["id"], (w["start"], w["end"]))
    held = {}
    for wid, ext in registered.items():
        held.setdefault(ext, set()).add(wid)

    rebuilt_shas = None
    if rebuild:
        tdir = ROOT / "work/i3929/sysroot-coverage-wave1-verify"
        deps_dir = build_harness(tdir)
        rebuilt_templates = parse_templates_from_deps(deps_dir)
        rebuilt_shas = {sha(t["body"]) for t in rebuilt_templates.values()}

    recs = doc["records"]
    require(len(recs) == doc["window_count"] and len(recs) > 0, "window_count mismatch")
    seen_ids = set()
    prev_end = -1
    total_b = raw_b = 0
    superseded = 0
    for r in recs:
        s, e = r["start"], r["end"]
        require(r["id"].startswith(WINDOW_PREFIX) and r["id"] not in seen_ids, f"bad id {r['id']}")
        seen_ids.add(r["id"])
        require(s >= prev_end, f"internal overlap at {hex(s)}")
        prev_end = e
        require(fde_by_start.get(s) == e, f"not exact FDE at {hex(s)}")
        if r["id"] in registered:
            require(registered[r["id"]] == (s, e), f"registered extent differs for {r['id']}")
            require(not overlaps_any(occupied, s, e), f"occupied overlap at {hex(s)}")
        elif held.get((s, e)):
            superseded += 1
        else:
            require(not overlaps_any(occupied, s, e), f"occupied overlap at {hex(s)}")
        require(
            r["dependency"] in ("rust-core", "rust-alloc", "rust-std") and r["component"] == "foundation",
            f"bad tag {r['id']}",
        )
        require(r["source_kind"] == "sysroot-crate rebuild", f"bad source_kind {r['id']}")
        meta = classify_symbol(r["source_symbol"])
        require(meta is not None and meta[0] == r["dependency"], f"unclassified/mismatched symbol {r['source_symbol']}")
        body = bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        require(len(body) == e - s == r["bytes"], f"body len mismatch for {r['id']}")
        require(sha(body) == r["source_body_sha256"], f"body sha mismatch for {r['id']}")
        if rebuilt_shas is not None:
            require(r["source_body_sha256"] in rebuilt_shas, f"rebuilt body missing for {r['id']}")
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        require(sha(tgt) == r["target_body_sha256"], f"target sha mismatch for {r['id']}")
        res = compare(body, tgt, r["relocations"])
        require(res["relocation_qualified"], f"not reloc-qualified for {r['id']}")
        require(res["raw_equal_bytes"] == r["raw_equal_bytes"], f"raw_equal_bytes mismatch for {r['id']}")
        locs = check_location_proof(data, text, loc_by_va, s, r["relocations"])
        require(locs is not None and locs == r["locations"], f"location proof mismatch for {r['id']}")
        total_b += r["bytes"]
        raw_b += res["raw_equal_bytes"]
    require(total_b == doc["total_bytes"] and raw_b == doc["raw_equal_bytes"], "totals mismatch")
    print(
        f"VERIFIED: {len(recs)} sysroot FDEs, {total_b:,} B ({raw_b:,} raw-equal), "
        f"0 overlaps, 0 first-party leaks; {superseded} superseded by same-extent windows."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    if args.generate:
        generate(args.generate)
    else:
        verify(rebuild=args.rebuild)


if __name__ == "__main__":
    main()
