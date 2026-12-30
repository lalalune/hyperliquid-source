#!/usr/bin/env python3
"""RE-002 (#3929): same-extent comparison windows from hyper harness rebuilds with itoa 1.0.11.

Wave 3 (like wave 2) excludes every crate that is a workspace member of the source harness (cargo metadata).

For every still-unregistered .eh_frame FDE in the lower half of node #115 .text, take the harness
function body (any non-harness symbol in rustc 1.95.0 ThinLTO objects built from committed packet
harnesses) of the same byte length that agrees best on non-relocation bytes. Accept it as a comparison
candidate only when its x86-64 mnemonic sequence equals the target one (capstone) or at least 90% of
non-relocation bytes are equal, and the target body references no first-party panic Location.
Matched and unmatched candidates are both registered; byte_progress.compare decides equality.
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
PACKET_REL = "research/work-items/RE-002-i3929-hyper-itoa-census"
WINDOW_PREFIX = "node115-i3929-hitoa-"
MIN_BYTES = 64
MIN_RATIO = 0.9
TEXT_MID = 0x3C04E80
BUILD_MEMBERS = {}
SYSROOT = {"core": "rust-core", "alloc": "rust-alloc", "std": "rust-std"}
WRAPPERS = r"(?:core\.\.option\.\.Option\$LT\$|alloc\.\.boxed\.\.Box\$LT\$|alloc\.\.sync\.\.Arc\$LT\$|alloc\.\.vec\.\.Vec\$LT\$|core\.\.cell\.\.UnsafeCell\$LT\$)*"

FIRST_PARTY_PREFIXES = (
    "base/", "l1/", "node/", "db/", "net_utils/", "info_server/",
    "evm_rpc/", "global_constants/", "bincode_fork/",
)

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, load_registry, relaxation_bytes  # noqa: E402
from census_evidence import is_target_disassembly, own_placements  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def first_ident(s: str) -> str:
    m = re.match(r"^(\d+)", s)
    if not m:
        return ""
    n = len(m.group(1))
    return s[n:n + int(m.group(1))]


def owning_crate(sym: str):
    """Crate naming the symbol: Self type crate for impl blocks, pointee crate for drop glue."""
    if not sym.startswith("_ZN"):
        return None
    ident = first_ident(sym[3:])
    if ident.startswith("_$LT$"):
        inner = re.sub(r"^(\$RF\$|\*const\$u20\$|\*mut\$u20\$|mut\$u20\$)+", "", ident[5:])
        m = re.match(WRAPPERS + r"([A-Za-z_][A-Za-z0-9_]*)\.\.", inner)
        if m:
            return m.group(1)
        m = re.search(r"\$u20\$as\$u20\$([A-Za-z_][A-Za-z0-9_]*)\.\.", ident)
        return m.group(1) if m else None
    if ident in SYSROOT and "drop_in_place$LT$" in sym:
        m = re.search(r"drop_in_place\$LT\$" + WRAPPERS + r"([A-Za-z_][A-Za-z0-9_]*)\.\.", sym)
        return m.group(1) if m else ident
    return ident or None


def classify_symbol(sym: str):
    crate = owning_crate(re.sub(r"\.llvm\.\d+$", "", sym))
    if not crate or crate.startswith("hl_") or crate == "main":
        return None
    return SYSROOT.get(crate, "vendored-crates"), crate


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
    bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    shard_windows = []
    for shard in bw.get("shards", []):
        shard_windows.extend(json.loads((ROOT / shard).read_text(encoding="utf-8"))["windows"])
    for w in list(bw["windows"]) + shard_windows:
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
                intervals.append((s, e))
    intervals.sort()
    merged = []
    for s, e in intervals:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def load_registry_intervals():
    bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    rows = list(bw["windows"])
    for shard in bw.get("shards", []):
        rows.extend(json.loads((ROOT / shard).read_text(encoding="utf-8"))["windows"])
    return sorted((w["start"], w["end"]) for w in rows
                  if w.get("target") == "node115" and not w.get("id", "").startswith(WINDOW_PREFIX))


def superseded_starts(records):
    """Starts of records whose id is no longer registered because a window of exactly the same extent replaced it."""
    registered, held = {}, set()
    for w in load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            registered[w["id"]] = (w["start"], w["end"])
            held.add((w["start"], w["end"]))
    out = set()
    for r in records:
        extent = (r["start"], r["end"])
        if r["id"] in registered:
            assert registered[r["id"]] == extent, f"registered extent differs at {r['start']:#x}"
        else:
            assert extent in held, f"record at {r['start']:#x} is neither registered nor superseded"
            out.add(r["start"])
    return out


def overlaps_any(merged, s: int, e: int) -> bool:
    idx = bisect.bisect_right(merged, (s, float("inf")))
    if idx > 0 and merged[idx - 1][1] > s:
        return True
    if idx < len(merged) and merged[idx][0] < e:
        return True
    return False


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


def target_locations(data, text, loc_by_va, s, e):
    t_va, t_off = text["address"], text["offset"]
    body = data[t_off + s - t_va:t_off + e - t_va]
    locs = set()
    for i in range(len(body) - 6):
        if body[i] in (0x48, 0x4C) and body[i + 1] == 0x8D and (body[i + 2] & 0xC7) == 0x05:
            loc = loc_by_va.get(s + i + 7 + struct.unpack_from("<i", body, i + 3)[0])
            if loc:
                locs.add(loc)
    return sorted(locs)


def lock_versions(lock_path: Path):
    out = {}
    name = None
    for line in lock_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("name = "):
            name = line.split('"')[1].replace("-", "_")
        elif line.startswith("version = ") and name:
            out.setdefault(name, set()).add(line.split('"')[1])
            name = None
    return out


def workspace_members(harness):
    import subprocess
    meta = json.loads(subprocess.check_output(
        ["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1", "--no-deps",
         "--manifest-path", str(ROOT / harness / "Cargo.toml")]))
    members = set(meta["workspace_members"])
    return sorted({p["name"].replace("-", "_") for p in meta["packages"] if p["id"] in members})


def parse_candidates(builds):
    by_len = {}
    for label, deps_dir, harness in builds:
        versions = lock_versions(ROOT / harness / "Cargo.lock")
        own = set(workspace_members(harness))
        BUILD_MEMBERS[label] = sorted(own)
        for obj_p in sorted(Path(deps_dir).glob("*.rcgu.o")):
            for names, body, rels in object_functions_xindex(obj_p.read_bytes()):
                sym = next((n for n in names if classify_symbol(n) is not None), None)
                if not sym or len(body) < MIN_BYTES:
                    continue
                if any(t not in (2, 4, 9, 19, 22, 23, 41, 42) for _, t, _ in rels):
                    continue
                rel_dicts = sorted(({"offset": o, "width": 4, "kind": t, "addend": a} for o, t, a in rels),
                                   key=lambda r: (r["offset"], r["kind"], r["addend"]))
                masked = set()
                for r in rel_dicts:
                    k, o = r["kind"], r["offset"]
                    masked.update(range(max(0, o - 4) if k in (19, 22, 41, 42) else o,
                                        min(len(body), o + (12 if k == 19 else 4))))
                dep, crate = classify_symbol(sym)
                if crate in own:
                    continue
                by_len.setdefault(len(body), {}).setdefault(bytes(body), {
                    "symbol": re.sub(r"\.llvm\.\d+$", "", sym), "dependency": dep, "crate": crate,
                    "crate_versions": sorted(versions.get(crate, ())), "build": label, "harness": harness,
                    "body": bytes(body), "relocations": rel_dicts, "masked": masked})
    return by_len


def mnemonics(code: bytes):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [i.mnemonic for i in md.disasm(code, 0)]


def safe_compare(body, tgt, rels):
    adj = resolve_relocations(body, tgt, rels)
    if adj is None:
        adj = [r for r in rels if r["kind"] not in (19, 22)]
    for cand in (adj, [r for r in adj if r["kind"] not in (41, 42) or "relaxation" in r], []):
        try:
            return cand, compare(body, tgt, cand)
        except Exception:
            continue
    raise SystemExit("compare failed without relocations")


EXCLUDED_TARGETS = {
    0x29AF3F0: "debug_tuple name literal is Bytecode and the field Debug callee is 195 B; the rebuilt h2 body "
               "prints StreamId through a 419 B u32 Debug copy, so relocation masking would hide a different string",
}


def generate(builds, log):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit("Target binary SHA-256 mismatch")
    text, loc_by_va, fdes, _ = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals()
    by_len = parse_candidates(builds)
    stats = Counter()
    rows = []
    for f in sorted(fdes, key=lambda f: f["start"]):
        s, e = f["start"], f["end"]
        if f["section"] != ".text" or s >= TEXT_MID or e - s < MIN_BYTES or overlaps_any(occupied, s, e):
            continue
        stats["lower_unregistered"] += 1
        cands = by_len.get(e - s)
        if not cands:
            continue
        stats["same_length"] += 1
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        best = None
        for tpl in cands.values():
            body, masked = tpl["body"], tpl["masked"]
            eq = sum(1 for i in range(len(body)) if i not in masked and body[i] == tgt[i])
            ratio = eq / max(1, len(body) - len(masked))
            if best is None or ratio > best[0]:
                best = (ratio, tpl)
        ratio, tpl = best
        same_mn = mnemonics(tpl["body"]) == mnemonics(tgt)
        if not same_mn and ratio < MIN_RATIO:
            stats["rejected_weak_similarity"] += 1
            continue
        locs = target_locations(data, text, loc_by_va, s, e)
        if any(is_first_party_location(l) for l in locs):
            stats["rejected_first_party_location"] += 1
            continue
        if s in EXCLUDED_TARGETS:
            stats["rejected_different_literal_or_callee"] += 1
            continue
        rels, res = safe_compare(tpl["body"], tgt, tpl["relocations"])
        rows.append((s, e, tpl, rels, res, locs, sha(tgt), round(ratio, 4), same_mn))
    bodies_buf = bytearray()
    body_index = {}
    records = []
    for s, e, tpl, rels, res, locs, tsha, ratio, same_mn in rows:
        bsha = sha(tpl["body"])
        if bsha not in body_index:
            body_index[bsha] = len(bodies_buf)
            bodies_buf.extend(tpl["body"])
        records.append({
            "id": f"{WINDOW_PREFIX}{s:x}", "target": "node115", "component": "foundation",
            "dependency": tpl["dependency"], "crate": tpl["crate"], "crate_versions": tpl["crate_versions"],
            "source_build": tpl["build"], "harness": tpl["harness"],
            "source_kind": "published-crate rebuild", "start": s, "end": e, "bytes": e - s,
            "raw_equal": res["raw_equal"], "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_qualified": res["relocation_qualified"],
            "equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
            "selection_ratio": ratio, "mnemonic_sequence_equal": same_mn,
            "target_body_sha256": tsha, "source_symbol": tpl["symbol"], "source_body_sha256": bsha,
            "source_offset": body_index[bsha], "source_body_len": e - s,
            "relocations": rels, "locations": locs})
    bodies = bytes(bodies_buf)
    (HERE / "bodies.bin").write_bytes(bodies)
    doc = {
        "schema_version": 1, "target": TARGET, "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
        "builds": [{"label": l, "harness": h, "workspace_members": BUILD_MEMBERS[l]} for l, _, h in builds],
        "selection": {"min_bytes": MIN_BYTES, "text_mid": TEXT_MID, "min_ratio": MIN_RATIO,
                      "rule": "same length; best non-relocation byte agreement; mnemonic sequence equal or ratio >= min_ratio; no first-party Location"},
        "window_prefix": WINDOW_PREFIX, "window_count": len(records),
        "relocation_qualified_windows": sum(r["relocation_qualified"] for r in records),
        "raw_equal_windows": sum(r["raw_equal"] for r in records),
        "total_bytes": sum(r["bytes"] for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "relocation_qualified_bytes": sum(r["bytes"] for r in records if r["relocation_qualified"]),
        "stats": dict(stats), "bodies_sha256": sha(bodies), "records": records}
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in doc.items() if k not in ("records", "builds", "selection")}), file=log)
    deps = Counter()
    for r in records:
        deps[(r["dependency"], r["crate"], r["relocation_qualified"])] += r["bytes"]
    for (d, c, q), b in sorted(deps.items(), key=lambda x: -x[1]):
        print(f"  {d:16s} {c:24s} qualified={q!s:5s} {b:8d} B", file=log)


def build_delta(records, bodies_sha: str, census_sha: str):
    windows = []
    for idx, r in enumerate(records):
        state = "relocation-qualified match" if r["relocation_qualified"] else "unmatched same-extent candidate"
        packet = r["harness"].split("/")[2]
        windows.append({
            "id": r["id"],
            "label": r["crate"] + " " + state + ": " + r["source_symbol"][:96],
            "component": "foundation", "dependency": r["dependency"], "target": "node115",
            "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
            "source": {"path": f"{PACKET_REL}/bodies.bin", "encoding": "binary", "offset": r["source_offset"],
                       "length": r["bytes"], "body_sha256": r["source_body_sha256"]},
            "source_kind": "published-crate rebuild",
            "boundary_basis": ("Complete .eh_frame .text FDE compared with a same-length rustc 1.95.0 ThinLTO "
                               f"function from the committed {packet} harness rebuild ({state})"),
            "evidence": f"{PACKET_REL}/census.json",
            "relocations": ({"path": f"{PACKET_REL}/census.json", "pointer": ["records", idx, "relocations"]}
                            if r["relocations"] else None)})
    return {"schema_version": 1, "issue": 3929, "packet": PACKET_REL, "target_sha256": TARGET_SHA256,
            "evidence_sha256": {f"{PACKET_REL}/census.json": census_sha, f"{PACKET_REL}/bodies.bin": bodies_sha},
            "windows": windows}


def verify():
    data = (ROOT / TARGET).read_bytes()
    assert sha(data) == TARGET_SHA256
    doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes()
    assert sha(bodies) == doc["bodies_sha256"]
    text, loc_by_va, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_registry_intervals()
    superseded = superseded_starts(doc["records"])
    try:
        import capstone  # noqa: F401
        have_cs = True
    except ImportError:
        have_cs = False
    members = {b["label"]: set(b["workspace_members"]) for b in doc["builds"]}
    prev_end, total, raw, rq = -1, 0, 0, 0
    ids = set()
    for r in doc["records"]:
        s, e = r["start"], r["end"]
        assert r["id"] == f"{WINDOW_PREFIX}{s:x}" and r["id"] not in ids
        ids.add(r["id"])
        assert s >= prev_end and s < TEXT_MID
        prev_end = e
        assert fde_by_start.get(s) == e, f"not an exact FDE at {s:#x}"
        assert s in superseded or not overlaps_any(occupied, s, e), f"occupied overlap at {s:#x}"
        assert classify_symbol(r["source_symbol"]) == (r["dependency"], r["crate"])
        assert r["crate"] not in members[r["source_build"]], (hex(s), r["crate"])
        body = bodies[r["source_offset"]:r["source_offset"] + r["bytes"]]
        assert len(body) == e - s and sha(body) == r["source_body_sha256"]
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        assert sha(tgt) == r["target_body_sha256"]
        res = compare(body, tgt, r["relocations"])
        for k in ("raw_equal", "raw_equal_bytes", "relocation_qualified", "equal_non_relocation_bytes"):
            assert res[k] == r[k], (hex(s), k)
        assert not any(is_first_party_location(x) for x in target_locations(data, text, loc_by_va, s, e))
        assert r["mnemonic_sequence_equal"] or r["selection_ratio"] >= MIN_RATIO
        if have_cs:
            assert (mnemonics(body) == mnemonics(tgt)) == r["mnemonic_sequence_equal"]
        total += r["bytes"]
        raw += r["raw_equal_bytes"]
        rq += r["relocation_qualified"]
    assert total == doc["total_bytes"] and raw == doc["raw_equal_bytes"]
    assert len(doc["records"]) == doc["window_count"] and rq == doc["relocation_qualified_windows"]
    n = len(doc["records"])
    print(f"VERIFIED: {n} same-extent windows, {total:,} B, {rq} relocation-qualified, {raw:,} raw-equal B; "
          f"{len(superseded)} superseded by same-extent windows")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", nargs=3, action="append", metavar=("LABEL", "DEPS_DIR", "HARNESS"))
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.build:
        generate([tuple(b) for b in args.build], sys.stdout)
    else:
        verify()


if __name__ == "__main__":
    main()
