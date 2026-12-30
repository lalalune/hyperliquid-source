#!/usr/bin/env python3
"""RE-012 (#3929): serde default visitor methods of the NodeInfoRequest struct-variant visitors in node #115.

Matches rustc 1.95.0 ThinLTO harness bodies of serde_core::de::Visitor::{visit_some, visit_newtype_struct,
visit_byte_buf} (ContentDeserializer<serde_json::Error> instantiations, Result<NodeInfoRequest, Error> with
Err niche 0x8000000000000036) against unregistered node #115 FDEs. A target is attributed to info-api only
when its Expected-vtable PC32 field resolves (via .rela.dyn R_X86_64_RELATIVE) to a vtable whose
expecting() slot writes 'struct variant NodeInfoRequest::<Variant>'.
"""
import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from collections import Counter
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
PACKET_REL = "research/work-items/RE-012-i3929-node-info-request-visitor-defaults"
WINDOW_PREFIX = "node115-i3929-nirvd-"
COMPONENT = "info-api"
METHODS = ("visit_some", "visit_newtype_struct", "visit_byte_buf")
SYMBOL_RE = re.compile(r"^_ZN10serde_core2de7Visitor\d+(visit_some|visit_newtype_struct|visit_byte_buf)17h[0-9a-f]{16}E$")
NICHE = struct.pack("<Q", 0x8000000000000036)
EXPECT_PREFIX = "struct variant NodeInfoRequest::"

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, relaxation_bytes  # noqa: E402
from census_evidence import is_target_disassembly, own_placements, owned_repeat_extents, repeats_owned_window  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


# Wave 1 stores the pre-link inputs inline in the registry and repeats
# them in an archive. An archive is evidence of a prior comparison only
# when its inputs and the active placement identify the same FDE.
WAVE1 = "research/work-items/RE-011-i3921-info-api-relocations-wave1-115"
WAVE1_ARCHIVE_SHA = "fe07ba8a14e1abde3de8f1cdb78c0e82de7845143aa9b1f76ffc0b94759787a7"


def repeats_wave1_input(row, owner, original, relocations):
    if not owner or not original or owner.get("prior_candidate") != original:
        return False
    if (owner.get("evidence") != WAVE1 + "/comparison.json"
            or any(owner.get(k) != original[k] for k in
                   ("id", "component", "target", "start", "end", "target_body_sha256"))):
        return False
    size = original["end"] - original["start"]
    return row == {
        "id": original["id"], "group": f"visitor_defaults_{size}b",
        "start": original["start"], "end": original["end"], "size": size,
        "source": original["source"], "relocations": relocations,
    }


def load_occupied_intervals(prior=None):
    intervals = []
    bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    repeats = owned_repeat_extents(ROOT, bw, WINDOW_PREFIX)
    shard_windows = []
    for shard in bw.get("shards", []):
        shard_windows.extend(json.loads((ROOT / shard).read_text(encoding="utf-8"))["windows"])
    windows = list(bw["windows"]) + shard_windows
    owners = {w["id"]: w for w in windows if w["id"].startswith(WINDOW_PREFIX)}
    for w in windows:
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
        archive = (prior and p == ROOT / WAVE1 / "previous.json" and isinstance(d, dict)
                   and d.get("target_sha256") == TARGET_SHA256
                   and sha(p.read_bytes()) == WAVE1_ARCHIVE_SHA)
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
                wid = w.get("id")
                if (archive and wid in prior and wid in owners
                        and repeats_wave1_input(w, owners[wid], *prior[wid])
                        and (ROOT / WAVE1 / "comparison.json", wid, s, e,
                             owners[wid]["source"]["body_sha256"]) in placements):
                    continue
                if repeats_owned_window(repeats, w, s, e):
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




def relative_map(data: bytes):
    rd = {x["name"]: x for x in sections(data)}[".rela.dyn"]
    out = {}
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            out[r_off] = r_add
    return out


def va_bytes(data: bytes, va: int, n: int):
    for x in sections(data):
        if x["address"] and x["address"] <= va and va + n <= x["address"] + x["size"] and x.get("type") != 8:
            o = x["offset"] + va - x["address"]
            return data[o:o + n]
    return None


WRITE_STR_PREFIX = bytes.fromhex("488b3e488b4608488b4018488d35")


def expecting_string(data: bytes, rel: dict, vtable: int):
    """Decode slot 3 of a serde Expected vtable when it is f.write_str(literal)."""
    fn = rel.get(vtable + 24)
    if fn is None:
        return None
    code = va_bytes(data, fn, 25)
    if code is None or code[:14] != WRITE_STR_PREFIX or code[18] != 0xBA or code[23:25] != b"\xff\xe0":
        return None
    disp = struct.unpack_from("<i", code, 14)[0]
    n = struct.unpack_from("<I", code, 19)[0]
    if n > 256:
        return None
    lit = va_bytes(data, fn + 18 + disp, n)
    try:
        return None if lit is None else lit.decode("ascii")
    except UnicodeDecodeError:
        return None


def variant_of(data: bytes, rel: dict, start: int, tgt: bytes, relocations: list):
    """Return the NodeInfoRequest variant named by the body Expected vtable, or None."""
    names = set()
    for r in relocations:
        if r["kind"] != 2:
            continue
        disp = struct.unpack_from("<i", tgt, r["offset"])[0]
        dest = start + r["offset"] + disp - r["addend"]
        e = expecting_string(data, rel, dest)
        if e is not None:
            names.add((dest, e))
    if len(names) != 1:
        return None
    dest, e = names.pop()
    if not e.startswith(EXPECT_PREFIX):
        return None
    return {"expected_vtable": dest, "expecting": e, "variant": e[len(EXPECT_PREFIX):]}


def strip_llvm(sym: str) -> str:
    return re.sub(r"\.llvm\.\d+$", "", sym)


def harness_templates(deps_dir: Path):
    out = {}
    for obj_p in sorted(deps_dir.glob("*.rcgu.o")):
        for names, body, rels in object_functions_xindex(obj_p.read_bytes()):
            sym = next((strip_llvm(n) for n in names if SYMBOL_RE.match(strip_llvm(n))), None)
            if not sym or NICHE not in body:
                continue
            if any(t not in (2, 4, 9, 41, 42) for _, t, _ in rels):
                continue
            rd = sorted(({"offset": o, "width": 4, "kind": t, "addend": a} for o, t, a in rels),
                        key=lambda r: (r["offset"], r["kind"]))
            method = SYMBOL_RE.match(sym).group(1)
            key = (method, body, tuple((r["offset"], r["kind"], r["addend"]) for r in rd))
            out.setdefault(key, {"symbol": sym, "method": method, "body": body, "relocations": rd})
    return list(out.values())


def find_matches(data, templates, occupied):
    text, _loc, fdes, _ = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    rel = relative_map(data)
    by_len = {}
    for f in fdes:
        if f["section"] == ".text" and not overlaps_any(occupied, f["start"], f["end"]):
            by_len.setdefault(f["end"] - f["start"], []).append((f["start"], f["end"]))
    matched, stats = {}, Counter()
    for tpl in templates:
        body = tpl["body"]
        for s, e in by_len.get(len(body), []):
            if s in matched:
                continue
            tgt = data[t_off + s - t_va: t_off + e - t_va]
            rels = resolve_relocations(body, tgt, tpl["relocations"])
            if rels is None or any("relaxation" in r for r in rels):
                continue
            res = compare(body, tgt, rels)
            if not res["relocation_qualified"]:
                continue
            stats["relocation_qualified_candidates"] += 1
            owner = variant_of(data, rel, s, tgt, rels)
            if owner is None:
                stats["rejected_not_node_info_request_expected_vtable"] += 1
                continue
            matched[s] = (s, e, tpl, rels, res, owner, sha(tgt))
    return [matched[k] for k in sorted(matched)], stats


PROFILE = ("opt-level=3, overflow-checks=true, lto=thin, bin crate, tikv-jemallocator 0.6.0, serde 1.0.229, "
           "serde_json 1.0.154 [raw_value], RUSTFLAGS=-C save-temps")
BASIS = ("Complete .eh_frame .text FDE matched to a rustc 1.95.0 ThinLTO harness whose Result<NodeInfoRequest, "
         "serde_json::Error> has the same Err niche (0x8000000000000036); owner from the Expected-vtable PC32 field "
         "resolved through .rela.dyn to expecting() = struct variant NodeInfoRequest::<Variant>")


def generate(deps_dir: Path, delta_path):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit("Target binary SHA-256 mismatch")
    templates = harness_templates(deps_dir)
    print("harness templates:", len(templates), dict(Counter(t["method"] for t in templates)))
    rows, stats = find_matches(data, templates, load_occupied_intervals())
    bodies, index, records = bytearray(), {}, []
    for s, e, tpl, rels, res, owner, tsha in rows:
        b = tpl["body"]
        h = sha(b)
        if h not in index:
            index[h] = len(bodies)
            bodies.extend(b)
        records.append({
            "id": WINDOW_PREFIX + format(s, "x"), "target": "node115", "component": COMPONENT,
            "start": s, "end": e, "bytes": e - s, "method": tpl["method"],
            "variant": owner["variant"], "expecting": owner["expecting"],
            "expected_vtable": owner["expected_vtable"],
            "raw_equal": res["raw_equal"], "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_qualified": True, "target_body_sha256": tsha,
            "source_symbol": tpl["symbol"], "source_body_sha256": h,
            "source_offset": index[h], "source_body_len": len(b), "relocations": rels,
        })
    bb = bytes(bodies)
    (HERE / "bodies.bin").write_bytes(bb)
    doc = {
        "schema_version": 1, "target": TARGET, "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)", "profile": PROFILE,
        "component": COMPONENT, "window_prefix": WINDOW_PREFIX, "window_count": len(records),
        "total_bytes": sum(r["bytes"] for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "raw_equal_windows": sum(r["raw_equal"] for r in records),
        "variants": len({r["variant"] for r in records}),
        "by_method": dict(sorted(Counter(r["method"] for r in records).items())),
        "stats": dict(stats), "unique_bodies": len(index), "bodies_sha256": sha(bb),
        "records": records,
    }
    cb = (json.dumps(doc, indent=2) + "\n").encode()
    (HERE / "census.json").write_bytes(cb)
    print("Generated", len(records), "FDEs", doc["total_bytes"], "B,", doc["raw_equal_bytes"], "raw-equal B,",
          doc["variants"], "variants, by_method", doc["by_method"], "stats", dict(stats))
    if delta_path:
        delta = build_delta(records, sha(bb), sha(cb))
        Path(delta_path).write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        print("Wrote delta:", delta_path, len(delta["windows"]))


def build_delta(records, bodies_sha: str, census_sha: str):
        windows = []
        for i, r in enumerate(records):
            windows.append({
                "id": r["id"],
                "label": "info-api NodeInfoRequest::%s struct-variant visitor serde_core::de::Visitor::%s (ContentDeserializer default, %#x)"
                         % (r["variant"], r["method"], r["start"]),
                "component": COMPONENT, "target": "node115", "start": r["start"], "end": r["end"],
                "target_body_sha256": r["target_body_sha256"],
                "source": {"path": PACKET_REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"],
                           "length": r["bytes"], "body_sha256": r["source_body_sha256"]},
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": BASIS,
                "evidence": PACKET_REL + "/census.json",
                "relocations": {"path": PACKET_REL + "/census.json", "pointer": ["records", i, "relocations"]},
            })
        delta = {"schema_version": 1, "issue": 3929, "packet": PACKET_REL, "target_sha256": TARGET_SHA256,
                 "evidence_sha256": {PACKET_REL + "/census.json": census_sha, PACKET_REL + "/bodies.bin": bodies_sha},
                 "windows": windows}
        return delta


def verify():
    data = (ROOT / TARGET).read_bytes()
    assert sha(data) == TARGET_SHA256
    doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes()
    assert sha(bodies) == doc["bodies_sha256"]
    text, _loc, _f, fde_by_start = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    rel = relative_map(data)
    delta = build_delta(doc["records"], sha(bodies), sha((HERE / "census.json").read_bytes()))
    prior = {w["id"]: (w, r["relocations"]) for w, r in zip(delta["windows"], doc["records"])}
    occupied = load_occupied_intervals(prior)
    prev, total, raw = -1, 0, 0
    for r in doc["records"]:
        s, e = r["start"], r["end"]
        assert r["id"] == WINDOW_PREFIX + format(s, "x") and s >= prev and r["component"] == COMPONENT
        prev = e
        assert fde_by_start.get(s) == e, "not an exact FDE at %#x" % s
        assert not overlaps_any(occupied, s, e), "overlaps another registered window at %#x" % s
        assert SYMBOL_RE.match(r["source_symbol"]) and r["method"] in METHODS
        body = bodies[r["source_offset"]: r["source_offset"] + r["source_body_len"]]
        assert len(body) == e - s and sha(body) == r["source_body_sha256"] and NICHE in body
        tgt = data[t_off + s - t_va: t_off + e - t_va]
        assert sha(tgt) == r["target_body_sha256"]
        res = compare(body, tgt, r["relocations"])
        assert res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"]
        owner = variant_of(data, rel, s, tgt, r["relocations"])
        assert owner is not None and owner["variant"] == r["variant"]
        assert owner["expected_vtable"] == r["expected_vtable"]
        total += e - s
        raw += res["raw_equal_bytes"]
    assert len(doc["records"]) == doc["window_count"]
    assert total == doc["total_bytes"] and raw == doc["raw_equal_bytes"]
    print("VERIFIED:", len(doc["records"]), "FDEs,", total, "B,", raw, "raw-equal B,",
          doc["variants"], "NodeInfoRequest variants, 0 overlaps")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--generate", type=Path, help="harness target release/deps directory built with -C save-temps")
    ap.add_argument("--delta", type=Path)
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.delta)
    else:
        verify()


if __name__ == "__main__":
    main()
