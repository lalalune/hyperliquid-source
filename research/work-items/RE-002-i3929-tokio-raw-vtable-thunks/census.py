"""RE-002 (#3929): tokio task::raw vtable thunks in the lower half of node #115 .text.

tokio task::raw::{poll, try_read_output, drop_join_handle_slow, shutdown} each forward to the
Harness<T, S> method of the same name; rustc 1.95.0 ThinLTO compiles each into a 5-byte function
`jmp Harness<T,S>::<method>` (e9 + R_X86_64_PLT32). A still-unregistered lower-half 5-byte target FDE is
admitted only when all of these hold:
  1. its bytes are e9 rel32 and the decoded destination is the exact start of a registered node115
     comparison window whose label names one mangled symbol;
  2. that symbol (hash and .llvm suffix stripped) equals the PLT32 callee symbol of exactly one raw thunk
     name in the source build (callee identity is equal, not only the shape);
  3. exactly one R_X86_64_RELATIVE relocation in .rela.dyn points at the thunk, at the slot of the tokio
     task Vtable that the raw name occupies (poll 0, try_read_output 3, drop_join_handle_slow 4,
     shutdown 6), and that vtable has RELATIVE pointers in slots 0..6 and none in slots 7..9
     (trailer_offset, scheduler_offset, id_offset are constants).
Every admitted window is a relocation-qualified match: the opcode byte is equal and the masked
displacement is the PLT32 field. No target displacement is written into the source body.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "hsf_census_for_trt", HERE.parent / "RE-002-i3929-harness-small-fde-census" / "census.py")
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)

ROOT = C.ROOT
TARGET = C.TARGET
TARGET_SHA256 = C.TARGET_SHA256
PACKET_REL = "research/work-items/RE-002-i3929-tokio-raw-vtable-thunks"
WINDOW_PREFIX = "node115-i3929-trt-"
C.WINDOW_PREFIX = WINDOW_PREFIX
TEXT_MID = C.TEXT_MID
SLOTS = {"poll": 0, "try_read_output": 3, "drop_join_handle_slow": 4, "shutdown": 6}
RAW_RE = re.compile(r"^_ZN5tokio7runtime4task3raw(\d+)([a-z_]+)17h[0-9a-f]{16}E$")
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from packet_files import previous  # noqa: E402


def sha(b):
    return hashlib.sha256(b).hexdigest()


def strip(sym):
    return re.sub(r"17h[0-9a-f]{16}E", "E", re.sub(r"[.]llvm[.][0-9]+", "", sym))


def raw_name(sym):
    m = RAW_RE.match(re.sub(r"[.]llvm[.][0-9]+$", "", sym))
    if m and len(m.group(2)) == int(m.group(1)) and m.group(2) in SLOTS:
        return m.group(2)
    return None


def harness_thunks(deps_dir):
    """Return {raw name: [(symbol, callee symbol, body)]} for 5-byte e9/PLT32 raw thunks."""
    found = defaultdict(set)
    for p in sorted(Path(deps_dir).glob("*.rcgu.o")):
        obj = p.read_bytes()
        t = C.object_tables(obj)
        if not t:
            continue
        shs, str_sh, rela, syms, n = t

        def nm(i):
            off = str_sh[4] + syms[i][0]
            return obj[off:obj.index(b"\x00", off)].decode("utf-8", "replace")
        for si, (_, info, sec, val, size) in enumerate(syms):
            if size != 5 or (info & 0xF) != 2 or sec == 0 or sec >= n or val != 0:
                continue
            sh = shs[sec]
            r = rela.get(sec)
            if sh[5] != 5 or r is None or r[5] != 24:
                continue
            off, rinfo, add = struct.unpack_from("<QQq", obj, r[4])
            body = obj[sh[4]:sh[4] + 5]
            if body[0] != 0xE9 or off != 1 or add != -4 or (rinfo & 0xFFFFFFFF) != 4:
                continue
            sym = nm(si)
            name = raw_name(sym)
            if name:
                found[name].add((re.sub(r"[.]llvm[.][0-9]+$", "", sym), nm(rinfo >> 32), bytes(body)))
    return {k: sorted(v) for k, v in found.items()}


def relative_relocs(data):
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    st = secs[shstrndx]
    rel = {}
    for s in secs:
        if data[st[4] + s[0]:data.index(b"\x00", st[4] + s[0])] == b".rela.dyn":
            for o in range(s[4], s[4] + s[5], 24):
                off, info, add = struct.unpack_from("<QQq", data, o)
                if info & 0xFFFFFFFF == 8:
                    rel[off] = add
    return rel


def inverse(rel):
    inv = defaultdict(list)
    for o, a in rel.items():
        inv[a].append(o)
    return inv


def registry_rows():
    bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    rows = list(bw["windows"])
    for shard in bw.get("shards", []):
        rows.extend(json.loads((ROOT / shard).read_text(encoding="utf-8"))["windows"])
    return [w for w in rows if w.get("target") == "node115" and not w["id"].startswith(WINDOW_PREFIX)]


_EVIDENCE = {}


def label_symbol(row):
    """Mangled symbol named by the registered row: its label, else its evidence record source_symbol."""
    m = re.findall(r"_ZN[0-9A-Za-z_$.]+", row.get("label", ""))
    if len(m) == 1:
        return strip(m[0])
    if m:
        return None
    ev = row.get("evidence", "")
    if ev not in _EVIDENCE:
        try:
            recs = json.loads((ROOT / ev).read_text(encoding="utf-8")).get("records", [])
            _EVIDENCE[ev] = {r.get("id"): r for r in recs if isinstance(r, dict)}
        except (OSError, ValueError, AttributeError):
            _EVIDENCE[ev] = {}
    rec = _EVIDENCE[ev].get(row["id"])
    sym = rec.get("source_symbol") if rec else None
    return strip(sym) if isinstance(sym, str) and sym.startswith("_ZN") else None


def check_vtable(rel, inv, s, name):
    refs = inv.get(s, [])
    if len(refs) != 1:
        return None
    base = refs[0] - 8 * SLOTS[name]
    if all(base + 8 * k in rel for k in range(7)) and not any(base + 8 * k in rel for k in (7, 8, 9)):
        return base
    return None


def candidates(data, thunks, occupied):
    text, _, fdes, _ = C.load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    by_start = {w["start"]: w for w in registry_rows()}
    callee_to_name = defaultdict(set)
    for name, items in thunks.items():
        for _, callee, _ in items:
            callee_to_name[strip(callee)].add(name)
    rel = relative_relocs(data)
    inv = inverse(rel)
    stats = Counter()
    rows = []
    for f in sorted(fdes, key=lambda f: f["start"]):
        s, e = f["start"], f["end"]
        if f["section"] != ".text" or s >= TEXT_MID or e - s != 5 or C.overlaps_any(occupied, s, e):
            continue
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        if tgt[0] != 0xE9:
            continue
        stats["lower_unregistered_5b_jmp"] += 1
        dest = s + 5 + struct.unpack_from("<i", tgt, 1)[0]
        row = by_start.get(dest)
        if row is None:
            stats["rejected_destination_unregistered"] += 1
            continue
        dsym = label_symbol(row)
        names = callee_to_name.get(dsym, set()) if dsym else set()
        if len(names) != 1:
            stats["rejected_no_unique_raw_thunk_for_destination"] += 1
            continue
        name = next(iter(names))
        base = check_vtable(rel, inv, s, name)
        if base is None:
            stats["rejected_vtable_slot"] += 1
            continue
        stats["accepted_" + name] += 1
        rows.append({"start": s, "end": e, "name": name, "destination": dest, "destination_window": row["id"],
                     "destination_symbol": dsym, "vtable": base, "vtable_slot": SLOTS[name], "tgt": tgt})
    return rows, stats


def generate(label, deps_dir, harness, log):
    data = (ROOT / TARGET).read_bytes()
    assert sha(data) == TARGET_SHA256
    thunks = harness_thunks(deps_dir)
    for name in SLOTS:
        callees = sorted({strip(c) for _, c, _ in thunks.get(name, [])})
        print(f"harness {name}: {len(thunks.get(name, []))} thunk(s) -> {callees}", file=log)
    rows, stats = candidates(data, thunks, C.load_registry_intervals())
    bodies = bytearray()
    body_off = {}
    records = []
    for r in rows:
        sym, callee, body = [x for x in thunks[r["name"]] if strip(x[1]) == r["destination_symbol"]][0]
        if body not in body_off:
            body_off[body] = len(bodies)
            bodies.extend(body)
        rels = [{"offset": 1, "width": 4, "kind": 4, "addend": -4}]
        res = compare(body, r["tgt"], rels)
        records.append({
            "id": WINDOW_PREFIX + format(r["start"], "x"), "target": "node115",
            "component": "foundation", "dependency": "vendored-crates", "crate": "tokio",
            "source_build": label, "harness": harness,
            "start": r["start"], "end": r["end"], "bytes": 5, "raw_name": r["name"],
            "source_symbol": sym, "source_callee_symbol": callee,
            "destination": r["destination"], "destination_window": r["destination_window"],
            "destination_symbol": r["destination_symbol"], "vtable": r["vtable"], "vtable_slot": r["vtable_slot"],
            "raw_equal": res["raw_equal"], "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_qualified": res["relocation_qualified"],
            "equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
            "target_body_sha256": sha(r["tgt"]), "source_body_sha256": sha(body),
            "source_offset": body_off[body], "relocations": rels})
    bodies = bytes(bodies)
    (HERE / "bodies.bin").write_bytes(bodies)
    lock = C.lock_versions(ROOT / harness / "Cargo.lock")
    doc = {"schema_version": 1, "target": TARGET, "target_sha256": TARGET_SHA256,
           "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
           "build": {"label": label, "harness": harness, "tokio_versions": sorted(lock.get("tokio", ()))},
           "selection": __doc__.strip().split("\n\n", 1)[1],
           "window_prefix": WINDOW_PREFIX, "window_count": len(records),
           "relocation_qualified_windows": sum(r["relocation_qualified"] for r in records),
           "total_bytes": sum(r["bytes"] for r in records),
           "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
           "stats": dict(stats), "bodies_sha256": sha(bodies), "records": records}
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in doc.items() if k not in ("records", "selection")}), file=log)


def verify():
    data = (ROOT / TARGET).read_bytes()
    assert sha(data) == TARGET_SHA256
    doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes()
    assert sha(bodies) == doc["bodies_sha256"]
    text, _, _, fde_by_start = C.load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = C.load_registry_intervals()
    by_id = {w["id"]: w for w in registry_rows()}
    rel = relative_relocs(data)
    inv = inverse(rel)
    total = raw = rq = 0
    prev = -1
    for r in doc["records"]:
        s, e = r["start"], r["end"]
        assert r["id"] == WINDOW_PREFIX + format(s, "x") and prev < s < TEXT_MID and e - s == 5
        prev = s
        assert fde_by_start.get(s) == e, hex(s)
        assert not C.overlaps_any(occupied, s, e), "occupied overlap at %#x" % s
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        assert sha(tgt) == r["target_body_sha256"] and tgt[0] == 0xE9
        body = bodies[r["source_offset"]:r["source_offset"] + 5]
        assert sha(body) == r["source_body_sha256"] and body == b"\xe9\x00\x00\x00\x00"
        assert raw_name(r["source_symbol"]) == r["raw_name"]
        dest = s + 5 + struct.unpack_from("<i", tgt, 1)[0]
        assert dest == r["destination"]
        drow = by_id[r["destination_window"]]
        assert drow["start"] == dest
        while label_symbol(drow) is None and "evidence" in drow.get("prior_candidate", {}):
            drow = previous(drow)
        assert label_symbol(drow) == r["destination_symbol"] == strip(r["source_callee_symbol"])
        assert check_vtable(rel, inv, s, r["raw_name"]) == r["vtable"]
        assert SLOTS[r["raw_name"]] == r["vtable_slot"]
        res = compare(body, tgt, r["relocations"])
        for k in ("raw_equal", "raw_equal_bytes", "relocation_qualified", "equal_non_relocation_bytes"):
            assert res[k] == r[k], (hex(s), k)
        assert r["relocation_qualified"]
        total += 5
        raw += r["raw_equal_bytes"]
        rq += 1
    assert total == doc["total_bytes"] and raw == doc["raw_equal_bytes"]
    assert rq == doc["relocation_qualified_windows"] == doc["window_count"] == len(doc["records"])
    print("VERIFIED: %d tokio raw vtable thunk windows, %d B, %d relocation-qualified, %d raw-equal B"
          % (len(doc["records"]), total, rq, raw))


def build_delta(records, bodies_sha, census_sha):
    windows = []
    for idx, r in enumerate(records):
        windows.append({
            "id": r["id"],
            "label": "tokio relocation-qualified match: " + r["source_symbol"],
            "component": "foundation", "dependency": "vendored-crates", "target": "node115",
            "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
            "source": {"path": PACKET_REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"],
                       "length": 5, "body_sha256": r["source_body_sha256"]},
            "source_kind": "published-crate rebuild",
            "boundary_basis": ("Complete 5-byte .eh_frame .text FDE compared with the rustc 1.95.0 ThinLTO tokio "
                               "task::raw thunk; the PLT32 destination is the registered window of the equal "
                               "Harness callee symbol and the target thunk sits in the matching task Vtable slot"),
            "evidence": PACKET_REL + "/census.json",
            "relocations": {"path": PACKET_REL + "/census.json", "pointer": ["records", idx, "relocations"]}})
    return {"schema_version": 1, "issue": 3929, "packet": PACKET_REL, "target_sha256": TARGET_SHA256,
            "evidence_sha256": {PACKET_REL + "/census.json": census_sha, PACKET_REL + "/bodies.bin": bodies_sha},
            "windows": windows}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build", nargs=3, metavar=("LABEL", "DEPS_DIR", "HARNESS"))
    ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    if a.build:
        generate(*a.build, sys.stdout)
    else:
        verify()


if __name__ == "__main__":
    main()
