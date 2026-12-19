"""Fill the relocation fields of serialization codec windows that equal node 115 outside those fields.

Inputs: previous.json (the registry entries as they were before this packet, pinned by --select), the source
bodies and relocation records they point to, and the target binary (read as data, never run).
Every field is filled with the bytes #115 holds there. Each destination is decoded and checked first:
a call must land on an .eh_frame function start or in .plt, a GOT load on a .got slot, other PC-relative
fields inside an allocated section. Where a call relocation names a symbol and the evidence row of a
registered window names the same demangled symbol, that window start is a prediction made without the
target field; it is reported as confirmed or refuted, and a refuted window is not placed.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import elf_index

BIN = ROOT / "artifacts/node/115/hl-node"
INVENTORY = ROOT / "research/work-items/RE-005-node115-serialization-codec-closure/inventory.tsv"
SKIP_SHARDS = ("research/byte-windows/exact-copies.json", "research/byte-windows/exact-copies-differing-callees.json")


def ptr(obj, path):
    for key in path:
        obj = obj[key]
    return obj


def registry():
    main = json.loads((ROOT / "research/byte-windows.json").read_text())
    rows = [("research/byte-windows.json", w) for w in main["windows"]]
    for shard in main["shards"]:
        rows += [(shard, w) for w in json.loads((ROOT / shard).read_text())["windows"]]
    return main, rows


def body(src, size):
    data = (ROOT / src["path"]).read_bytes()
    if src.get("encoding") == "hex":
        data = bytes.fromhex(data.decode("ascii"))
    begin = src.get("offset", 0)
    data = data[begin:begin + src.get("length", size)]
    assert hashlib.sha256(data).hexdigest() == src["body_sha256"], src["path"]
    return data


class Target:
    def __init__(self):
        self.data = BIN.read_bytes()
        self.secs = [s for s in elf_index.sections(self.data) if s["flags"] & 2 and s["address"]]
        self.starts = {e["start"] for e in elf_index.unwind_index(self.data)[1]}

    def section(self, va):
        for s in self.secs:
            if s["address"] <= va < s["address"] + s["size"]:
                return s["name"]
        return None

    def read(self, va, n):
        for s in self.secs:
            if s["address"] <= va and va + n <= s["address"] + s["size"] and s["type"] != 8:
                off = s["offset"] + va - s["address"]
                return self.data[off:off + n]
        raise ValueError(hex(va))


def demangle(names):
    names = sorted(set(names))
    out = subprocess.run(["c++filt"], input="\n".join(names), capture_output=True, text=True, check=True).stdout.split("\n")
    return {a: re.sub(r"\[[0-9a-f]+\]|::h[0-9a-f]{16}$", "", b) for a, b in zip(names, out)}


def clean_symbol(sym):
    if not isinstance(sym, str):
        return None
    sym = sym[6:] if sym.startswith(".text.") else sym
    return sym if sym.startswith(("_R", "_ZN")) else None


def select():
    _, rows = registry()
    inv = [l.split("\t") for l in INVENTORY.read_text().splitlines()[1:]]
    own = {int(r[0], 16): int(r[1], 16) for r in inv if r[6] == "serialization"}
    t = Target()
    picked, skipped = [], []
    for shard, w in rows:
        if w.get("target") != "node115" or own.get(w["start"]) != w["end"] or not w.get("relocations"):
            continue
        if shard in SKIP_SHARDS:
            skipped.append([hex(w["start"]), shard])
            continue
        src = body(w["source"], w["end"] - w["start"])
        rel = ptr(json.loads((ROOT / w["relocations"]["path"]).read_text()), w["relocations"]["pointer"])
        res = byte_progress.compare(src, t.read(w["start"], len(src)), rel)
        if res["raw_equal"] or not res["relocation_qualified"]:
            continue
        picked.append({"id": w["id"], "shard": shard, "start": hex(w["start"]), "end": hex(w["end"]),
                       "evidence": w.get("evidence"), "source": w["source"], "relocations": w["relocations"],
                       "prior_candidate": w.get("prior_candidate")})
    picked.sort(key=lambda r: int(r["start"], 16))
    return {"windows": picked, "skipped_registered_by_copy_pipeline": sorted(skipped)}


def symbol_index(prev):
    found = {}
    _, rows = registry()
    files = {w["evidence"] for _, w in rows if w.get("target") == "node115" and str(w.get("evidence", "")).endswith(".json")}
    files |= {r["evidence"] for r in prev if r.get("evidence")}
    for f in sorted(files):
        p = ROOT / f
        if not p.is_file():
            continue
        try:
            stack = [json.loads(p.read_text())]
        except ValueError:
            continue
        while stack:
            o = stack.pop()
            if isinstance(o, dict):
                st, sym = o.get("start"), clean_symbol(o.get("symbol"))
                if sym and st is not None and "target_pc" not in o:
                    try:
                        found.setdefault(sym, set()).add(int(st, 16) if isinstance(st, str) else int(st))
                    except (TypeError, ValueError):
                        pass
                stack.extend(o.values())
            elif isinstance(o, list):
                stack.extend(o)
    return found


def classify(t, kind, dest, relaxed):
    sec = t.section(dest)
    if kind == 23:
        return "tls offset"
    if kind == 4:
        if dest in t.starts:
            return "call: function start"
        return "call: plt" if sec and sec.startswith(".plt") else "BAD call"
    if kind in (9, 41, 42) and not relaxed:
        return "got slot" if sec == ".got" else "BAD got"
    if sec is None:
        return "BAD outside sections"
    if sec == ".text":
        return "pc32: function start" if dest in t.starts else "pc32: .text inside function"
    return "pc32: " + sec


V0_CRATE = re.compile(r"C(?:s[0-9A-Za-z]*_)?(\d+)([0-9A-Za-z_]+)")


def instantiating_crate(sym):
    """The instantiating crate a v0 symbol ends with (`Cs<hash>_4node`), or None.

    c++filt drops it, so the copies of one generic monomorphised in different crates share a demangled
    name. They are different functions: a prediction only stands between symbols of the same crate.
    """
    if not sym.startswith("_R"):
        return None
    sym = sym.split(".", 1)[0]
    for i in range(len(sym) - 1, 1, -1):
        m = sym[i] == "C" and V0_CRATE.fullmatch(sym, i)
        if m and int(m.group(1)) == len(m.group(2)):
            return m.group(0)
    return None


def place(prev):
    t = Target()
    idx = symbol_index(prev)
    loaded = [ptr(json.loads((ROOT / r["relocations"]["path"]).read_text()), r["relocations"]["pointer"]) for r in prev]
    reloc_syms = [s for rel in loaded for s in (clean_symbol(x.get("symbol")) for x in rel) if s]
    dm = demangle(list(idx) + reloc_syms)
    by_name = {}
    for sym, starts in idx.items():
        by_name.setdefault(dm[sym], {}).update({start: instantiating_crate(sym) for start in starts})
    out, blob, totals = [], bytearray(), {}
    for r, rel in zip(prev, loaded):
        start = int(r["start"], 16)
        src = body(r["source"], int(r["end"], 16) - int(r["start"], 16))
        tgt = t.read(start, len(src))
        res = byte_progress.compare(src, tgt, rel)
        assert res["relocation_qualified"] and not res["raw_equal"], r["id"]
        placed = bytearray(src)
        classes, confirmed, refuted, unpredicted = {}, 0, [], 0
        for x in rel:
            off, kind, addend = x["offset"], x.get("kind", x.get("type")), x["addend"]
            field = {off, off + 1, off + 2, off + 3}
            if "relaxation" in x:
                field |= byte_progress.relaxation_bytes(src, tgt, off, kind, x["relaxation"])
            for i in field:
                placed[i] = tgt[i]
            dest = start + off + int.from_bytes(tgt[off:off + 4], "little", signed=True) - addend
            cls = classify(t, kind, dest, "relaxation" in x)
            classes[cls] = classes.get(cls, 0) + 1
            sym = clean_symbol(x.get("symbol"))
            guess = by_name.get(dm[sym]) if sym else None
            if guess and len(guess) == 1:
                # A registered copy instantiated in another crate is a different function: no prediction.
                (other,) = guess.values()
                if None not in (other, instantiating_crate(sym)) and other != instantiating_crate(sym):
                    guess = None
            if kind == 4 and guess and len(guess) == 1:
                if dest in guess:
                    confirmed += 1
                else:
                    refuted.append([off, hex(dest), sorted(hex(g) for g in guess)])
            else:
                unpredicted += 1
        placed = bytes(placed)
        ok = placed == tgt and not any(c.startswith("BAD") for c in classes) and not refuted
        row = {"id": r["id"], "start": r["start"], "bytes": len(src), "fields": len(rel), "classes": dict(sorted(classes.items())),
               "predicted_confirmed": confirmed, "predicted_refuted": refuted, "not_predicted": unpredicted, "placed": ok}
        if ok:
            assert byte_progress.compare(placed, tgt, [])["raw_equal"]
            row.update(offset=len(blob), sha256=hashlib.sha256(placed).hexdigest())
            blob += placed
        out.append(row)
        for k, v in classes.items():
            totals[k] = totals.get(k, 0) + v
    done = [o for o in out if o["placed"]]
    summary = {"target_sha256": hashlib.sha256(t.data).hexdigest(), "windows": len(out), "placed_windows": len(done),
               "placed_bytes": sum(o["bytes"] for o in done), "fields": sum(o["fields"] for o in out),
               "destination_classes": dict(sorted(totals.items())),
               "predicted_confirmed": sum(o["predicted_confirmed"] for o in out),
               "predicted_refuted": sum(len(o["predicted_refuted"]) for o in out),
               "not_predicted": sum(o["not_predicted"] for o in out), "rows": out}
    return summary, bytes(blob)


def control(prev):
    r = prev[0]
    rel = ptr(json.loads((ROOT / r["relocations"]["path"]).read_text()), r["relocations"]["pointer"])
    src = bytearray(body(r["source"], int(r["end"], 16) - int(r["start"], 16)))
    tgt = Target().read(int(r["start"], 16), len(src))
    masked = {i for x in rel for i in range(x["offset"], x["offset"] + 4)}
    i = next(i for i in range(len(src)) if i not in masked)
    src[i] ^= 1
    return not byte_progress.compare(bytes(src), tgt, rel)["relocation_qualified"]


def dump(path, doc, indent):
    compact = "\n" not in path.read_text().strip()
    path.write_text(json.dumps(doc, separators=(",", ":")) + "\n" if compact else json.dumps(doc, indent=indent) + "\n")


def apply(prev, summary):
    main, _ = registry()
    rows = {o["id"]: o for o in summary["rows"] if o["placed"]}
    by_shard = {}
    for r in prev:
        if r["id"] in rows:
            by_shard.setdefault(r["shard"], {})[r["id"]] = r
    for shard, items in sorted(by_shard.items()):
        doc = main if shard == "research/byte-windows.json" else json.loads((ROOT / shard).read_text())
        for w in doc["windows"]:
            if w["id"] in items:
                o, r = rows[w["id"]], items[w["id"]]
                prior = {"evidence": r["evidence"], "source": r["source"], "relocations": r["relocations"]}
                if r.get("prior_candidate"):
                    prior["prior_candidate"] = r["prior_candidate"]
                w["prior_candidate"] = prior
                w["source"] = {"path": REL + "/placed.bin", "encoding": "binary", "offset": o["offset"],
                               "length": o["bytes"], "body_sha256": o["sha256"]}
                w.pop("relocations", None)
                w["evidence"] = REL + "/comparison.json"
        if shard != "research/byte-windows.json":
            dump(ROOT / shard, doc, 1)
    for name in ("placed.bin", "comparison.json"):
        main["evidence_sha256"][REL + "/" + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    dump(ROOT / "research/byte-windows.json", main, 2)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--select", action="store_true", help="pin previous.json from the current registry")
    ap.add_argument("--write", action="store_true", help="write placed.bin and comparison.json")
    ap.add_argument("--apply", action="store_true", help="point the registry entries at placed.bin")
    a = ap.parse_args()
    if a.select:
        (HERE / "previous.json").write_text(json.dumps(select(), indent=1) + "\n")
    prev = json.loads((HERE / "previous.json").read_text())
    summary, blob = place(prev["windows"])
    if a.write:
        (HERE / "placed.bin").write_bytes(blob)
        (HERE / "comparison.json").write_text(json.dumps(summary, indent=1) + "\n")
    else:
        assert (HERE / "placed.bin").read_bytes() == blob, "placed.bin differs"
        assert json.loads((HERE / "comparison.json").read_text()) == summary, "comparison.json differs"
    if a.apply:
        apply(prev["windows"], summary)
    print(json.dumps({k: v for k, v in summary.items() if k != "rows"}))
    print("not placed: " + " ".join(o["start"] for o in summary["rows"] if not o["placed"]))
    print("skipped, registered by the copy pipeline: " + " ".join(s for s, _ in prev["skipped_registered_by_copy_pipeline"]))
    print("control: one flipped non-field byte rejected" if control(prev["windows"]) else "control FAILED")


if __name__ == "__main__":
    main()
