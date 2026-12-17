"""Link-resolved census packet. Settings come from packet.json next to this file.

census.py --build DIR     build every harness source with build.sh into DIR
census.py --generate DIR  match DIR and write census.json and bodies.bin
census.py --verify        recheck committed records against node 115 (no build needed)
census.py --reproduce DIR regenerate from DIR in memory and require the committed records and bodies
"""
import argparse, hashlib, json, re, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]; REL = HERE.relative_to(ROOT).as_posix()
CFG = json.loads((HERE / "packet.json").read_text())
sys.path[:0] = [str(ROOT / CFG.get("modules", REL)), str(ROOT / "tools")]
from byte_progress import compare
from relnode import Node
WINDOW_PREFIX = CFG["prefix"]
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()

def names(symbols):
    out = subprocess.run(["c++filt"], input="\n".join(symbols) + "\n", text=True, capture_output=True, check=True).stdout.split("\n")
    return {s: re.sub(r"::h[0-9a-f]{16}$", "", re.sub(r"\[[0-9a-f]{12,16}\]", "", o)) for s, o in zip(symbols, out)}

def owner(name):
    """Library that defines the generic or method; drop glue belongs to the crate of the dropped type."""
    m = re.match(r"core::ptr::drop_in_place(?:::)?<(.*)>$", name); t = m.group(1) if m else name
    if " as core::ops::function::Fn" in name: return "rust-core"
    if t.startswith("<") and " as " in t:
        a, b = t[1:].rsplit(" as ", 1); a = a.lstrip("&*").replace("mut ", "", 1) if a[:1] in "&*" else a
        crate = re.match(r"\w+", a); t = a if crate and crate.group() in ("core", "alloc", "std") else b
        if name.startswith("<&") or name.startswith("<["): t = "core"
    m = re.search(r"\b(core|alloc|std)::", t) if t != "core" else re.match("(core)", t)
    return {"core": "rust-core", "alloc": "rust-alloc", "std": "rust-std"}.get(m.group(1)) if m else None

def select(build):
    from relmatch import run
    lines = []; hits = run([build], minb=CFG.get("min_bytes", 12), own=WINDOW_PREFIX, log=lambda *a: lines.append("".join(a)))
    picked, left = [], []
    nm = names(sorted({x["symbol"] for h in hits.values() for x in h}))
    for va, h in sorted(hits.items()):
        good = [x for x in h if not x["differs"] and all(r["outcome"] == "equal" or r["detail"].startswith(("thread-local", "zero-fill")) for r in x["resolution"])]
        want = CFG.get("slots", {}).get(hex(va))
        if want: good = [x for x in good if x["symbol"] == want["symbol"]]
        elif not any(x["equal"] for x in good): good = []
        ids = sorted({nm[x["symbol"]] for x in good}); dep = owner(ids[0]) if len(ids) == 1 else None
        if len(ids) == 1 and dep: picked.append((good[0], ids[0], dep, want["reason"] if want else "every reference resolves to this name only"))
        else: left.append({"start": hex(va), "bytes": h[0]["end"] - va, "names": ids[:4], "contradiction": next((r["detail"][:160] for r in h[0]["resolution"] if r["outcome"] == "differs"), None)})
    return picked, left, lines

def make(build):
    picked, left, lines = select(build); node = Node(); blob = bytearray(); at = {}; recs = []
    for x, name, dep, why in picked:
        body = bytes.fromhex(x["body"]); k = sha(body)
        if k not in at: at[k] = len(blob); blob += body
        tgt = node.at(x["start"], len(body)); c = compare(body, tgt, x["relocations"])
        recs.append({"id": f"{WINDOW_PREFIX}{x['start']:x}", "start": x["start"], "end": x["end"], "name": name, "symbol": x["symbol"], "dependency": dep, "identity": why,
            "source_offset": at[k], "source_body_sha256": k, "target_body_sha256": sha(tgt), "raw_equal_bytes": c["raw_equal_bytes"], "relocation_qualified": c["relocation_qualified"], "relocations": x["relocations"], "resolution": x["resolution"]})
    doc = {"schema_version": 1, "issue": CFG["issue"], "target_sha256": TARGET_SHA, "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)", "sources": CFG["sources"],
        "summary": {"windows": len(recs), "bytes": sum(r["end"] - r["start"] for r in recs), "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in recs)}, "records": recs, "not_registered": left}
    return (json.dumps(doc, indent=1) + "\n").encode(), bytes(blob), lines

def build_delta(records, bodies_sha, census_sha):
    return {"evidence_sha256": {REL + "/bodies.bin": bodies_sha, REL + "/census.json": census_sha}, "windows": [{
        "id": r["id"], "label": f"{r['name']} (0x{r['start']:x})", "component": CFG.get("component", "foundation"), "dependency": r["dependency"], "target": "node115",
        "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
        "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
        "source_kind": "rustc 1.95.0 ThinLTO rebuild", "boundary_basis": "Complete node 115 .eh_frame FDE; every relocation resolved against node memory",
        "evidence": REL + "/census.json", "relocations": {"path": REL + "/census.json", "pointer": ["records", i, "relocations"]} if r["relocations"] else None} for i, r in enumerate(records)]}

def verify():
    doc = json.loads((HERE / "census.json").read_text()); blob = (HERE / "bodies.bin").read_bytes(); node = Node(); flips = 0
    if sha(node.d) != TARGET_SHA or doc["target_sha256"] != TARGET_SHA: raise SystemExit("wrong target")
    for r in doc["records"]:
        n = r["end"] - r["start"]; body = blob[r["source_offset"]:r["source_offset"] + n]; tgt = node.at(r["start"], n)
        if node.fde.get(r["start"]) != r["end"] or sha(body) != r["source_body_sha256"] or sha(tgt) != r["target_body_sha256"]: raise SystemExit("extent or digest: " + r["id"])
        c = compare(body, tgt, r["relocations"])
        if not c["relocation_qualified"] or c["raw_equal_bytes"] != r["raw_equal_bytes"]: raise SystemExit("comparison: " + r["id"])
        fixed = {o for q in r["relocations"] for o in range(q["offset"], q["offset"] + 4)}; i = next(i for i in range(n) if i not in fixed)
        bad = bytearray(tgt); bad[i] ^= 1
        try: flips += not compare(body, bytes(bad), r["relocations"])["relocation_qualified"]
        except ValueError: flips += 1
    if flips != len(doc["records"]): raise SystemExit("a one-bit change was accepted")
    s = doc["summary"]; print(f"VERIFIED {s['windows']} windows, {s['bytes']} bytes; {flips} one-bit controls rejected")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for o in ("--build", "--generate", "--reproduce"): ap.add_argument(o)
    ap.add_argument("--verify", action="store_true"); a = ap.parse_args()
    if a.build:
        for src, cgu in CFG["sources"].items(): subprocess.run(["bash", str(HERE / "build.sh"), str(HERE / "harness" / src), str(Path(a.build).resolve() / Path(src).stem), cgu], check=True)
    if a.generate or a.reproduce:
        c, b, lines = make(a.generate or a.reproduce); print("\n".join(lines))
        if a.generate: (HERE / "census.json").write_bytes(c); (HERE / "bodies.bin").write_bytes(b); print("wrote", json.loads(c)["summary"])
        elif json.loads(c)["records"] != json.loads((HERE / "census.json").read_text())["records"] or b != (HERE / "bodies.bin").read_bytes(): raise SystemExit("rebuild differs from committed files")
        else: print("REPRODUCED all records and bodies.bin")
    if a.verify: verify()
