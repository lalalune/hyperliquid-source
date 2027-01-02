"""RE-009 (#3910): storage residual FDE census for node #115.

Recomputes the RE-001 component-denominator ownership (research/work-items/
RE-001-node115-component-denominators/verify.py, unchanged algorithm) against the
current byte-window registry, keeps the FDEs assigned disjointly to storage, and
lists those not covered by any registered node115 byte window. For each residual
FDE it records static observations only: size, body SHA-256, direct panic
Location paths, direct-call/LEA referrers (with the containing FDE) and GOT-slot
calls resolved through .rela.dyn to their destination and registered label.

Usage (after make fde-index):
  python3 research/work-items/RE-009-i3910-storage-residual-fdes/residual.py --generate
  python3 research/work-items/RE-009-i3910-storage-residual-fdes/residual.py --check
"""
import argparse
import bisect
import hashlib
import importlib.util
import inspect
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DENOM = "research/work-items/RE-001-node115-component-denominators/verify.py"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from elf_index import sections  # noqa: E402


def sha(b):
    return hashlib.sha256(b).hexdigest()


def num(n):
    return format(n, ",")


def storage_disjoint():
    spec = importlib.util.spec_from_file_location("re001_denominators", ROOT / DENOM)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    src = inspect.getsource(mod._build_summary)
    anchor = "    comp_rows = []\n"
    if src.count(anchor) != 1:
        raise SystemExit("RE-001 denominator algorithm changed; anchor not found")
    hook = ("    _capture[\"storage\"] = sorted((fdes[i][0], fdes[i][1], sorted(loc_refs.get(i, ()))) "
            "for i in disjoint_by_comp[\"storage\"])\n")
    cap = dict()
    scope = dict(mod.__dict__)
    scope["_capture"] = cap
    exec(src.replace(anchor, hook + anchor), scope)
    mod._build_summary = scope["_build_summary"]
    mod.recompute_full(ROOT, 8)
    return cap["storage"]


def registry_intervals():
    reg = load_registry(ROOT)
    return sorted((w["start"], w["end"], w["label"]) for w in reg["windows"] if w.get("target") == "node115")


def covering(intervals, a, b):
    i = bisect.bisect_right(intervals, (b,)) - 1
    out = []
    while i >= 0:
        s, e, lab = intervals[i]
        if s < b and a < e:
            out.append(lab)
        if a - s > 1 << 20:
            break
        i -= 1
    return out


def generate():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit("target SHA-256 mismatch")
    secs = dict((s["name"], s) for s in sections(data))
    text = secs[".text"]
    tv, to, ts = text["address"], text["offset"], text["size"]
    rd = secs[".rela.dyn"]
    got = dict()
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        o, inf, a = struct.unpack_from("<QQq", data, pos)
        if inf & 0xFFFFFFFF == 8:
            got[o] = a
    fde_rows = [ln.split("\t") for ln in (ROOT / "work/index/node-115-fde.tsv").read_text().splitlines()[1:]]
    fde_starts = [int(r[0], 16) for r in fde_rows]
    fde_ends = [int(r[1], 16) for r in fde_rows]
    intervals = registry_intervals()
    storage = storage_disjoint()
    residual = [(s, e, locs) for s, e, locs in storage if not covering(intervals, s, e)]
    targets = set(s for s, _, _ in residual)
    buf = data[to:to + ts]
    refs = dict((s, []) for s in targets)
    pat = rb"[\xe8\xe9]|[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"
    for m in re.finditer(pat, buf):
        i = m.start()
        n = i + 1 if buf[i] in (0xE8, 0xE9) else i + 3
        if n + 4 > len(buf):
            continue
        dest = tv + n + 4 + struct.unpack_from("<i", buf, n)[0]
        if dest in targets:
            site = tv + i
            k = bisect.bisect_right(fde_starts, site) - 1
            if k >= 0 and fde_starts[k] <= site < fde_ends[k] and fde_starts[k] != dest:
                refs[dest].append(dict(site=site, fde=fde_starts[k]))
    records = []
    for s, e, locs in residual:
        body = data[to + (s - tv):to + (e - tv)]
        gots = []
        for m in re.finditer(rb"\xff[\x15\x25]", body):
            j = m.start()
            if j + 6 > len(body):
                continue
            slot = s + j + 6 + struct.unpack_from("<i", body, j + 2)[0]
            if slot in got:
                d = got[slot]
                gots.append(dict(offset=j, slot=slot, destination=d, registered=covering(intervals, d, d + 1)[:1]))
        records.append(dict(start=s, end=e, bytes=e - s, body_sha256=sha(body), locations=locs,
                            referrers=refs[s][:16], got_calls=gots))
    total = sum(e - s for s, e, _ in storage)
    rbytes = sum(r["bytes"] for r in records)
    doc = dict(
        schema_version=1, target=TARGET, target_sha256=TARGET_SHA256, denominator_algorithm=DENOM,
        registry_windows_node115=len(intervals),
        storage_disjoint_fdes=len(storage), storage_disjoint_bytes=total,
        storage_registered_fdes=len(storage) - len(records), storage_registered_bytes=total - rbytes,
        residual_fdes=len(records), residual_bytes=rbytes, records=records,
    )
    (HERE / "residual.json").write_text(json.dumps(doc, indent=1) + "\n")
    summary(doc)


def summary(doc):
    print("storage disjoint FDEs %d (%s B); registered %d (%s B); residual %d (%s B)" % (
        doc["storage_disjoint_fdes"], num(doc["storage_disjoint_bytes"]),
        doc["storage_registered_fdes"], num(doc["storage_registered_bytes"]),
        doc["residual_fdes"], num(doc["residual_bytes"])))
    for r in doc["records"]:
        locs = sorted(set("/".join(x.split("/")[-3:]) for x in r["locations"]))
        gl = [hex(g["destination"]) + ("=" + g["registered"][0][:48] if g["registered"] else "") for g in r["got_calls"][:2]]
        refs = [hex(x["fde"]) for x in r["referrers"][:3]]
        print("%s %5d refs[%s] locs[%s] got[%s]" % (hex(r["start"]), r["bytes"], " ".join(refs) or "-",
                                                   " ".join(locs) or "-", " ; ".join(gl) or "-"))


def check():
    data = (ROOT / TARGET).read_bytes()
    assert sha(data) == TARGET_SHA256
    doc = json.loads((HERE / "residual.json").read_text())
    secs = dict((s["name"], s) for s in sections(data))
    text = secs[".text"]
    tv, to = text["address"], text["offset"]
    intervals = registry_intervals()
    now_covered = 0
    for r in doc["records"]:
        assert r["end"] - r["start"] == r["bytes"] > 0, hex(r["start"])
        assert sha(data[to + (r["start"] - tv):to + (r["end"] - tv)]) == r["body_sha256"]
        now_covered += bool(covering(intervals, r["start"], r["end"]))
    assert doc["residual_fdes"] == len(doc["records"])
    assert doc["residual_bytes"] == sum(r["bytes"] for r in doc["records"])
    print("CHECKED: %d residual storage FDEs (%s B); %d of them are covered by windows registered since generation" % (
        len(doc["records"]), num(doc["residual_bytes"]), now_covered))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.generate:
        generate()
    else:
        check()
