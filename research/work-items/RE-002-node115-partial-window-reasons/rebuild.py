"""Extract the probe functions from a build.sh output and write or check probes.bin / probes.json.

rebuild.py OUT --write    record the compiled bodies and their relocation fields
rebuild.py OUT            the compiled bodies must equal probes.bin and probes.json again
Nothing is executed; objects are read as ELF files.
"""
import argparse, hashlib, json, sys
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET.parent / "RE-002-node115-alloc-partials/tools"))
from relobj import members, strip  # noqa: E402

# (name, node address it is compared with, object directory, object file prefix, required symbol parts, length)
WANT = [
    ("finish_grow", 0x144dd50, "fg", "app.liblib64.", ["RawVecInner$LT$A$GT$11finish_grow"], 134),
    ("grow_one", 0x144dcf0, "fg", "app.liblib64.", ["RawVec$LT$T$C$A$GT$8grow_one"], 88),
    ("chan_vec_u8_drop", 0x2c8dca0, "chan/probe", "queueprobe.queueprobe.",
     ["ArcInner$LT$tokio..sync..mpsc..chan..Chan$LT$alloc..vec..Vec$LT$u8$GT$$C$tokio..sync..mpsc..bounded..Semaphore"], 227),
]


def extract(out):
    rows, blob = [], b""
    for name, target, sub, prefix, parts, length in WANT:
        hits = []
        for obj in members(out / sub):
            if not (obj.name.startswith(prefix) and obj.name.endswith(".rcgu.o")):
                continue
            for k, sym, body, rels in obj.funcs():
                if all(p in sym for p in parts):
                    hits.append((obj.name, strip(sym), body, rels, obj))
        bodies = {h[2] for h in hits}
        if len(bodies) != 1:
            raise SystemExit("FAIL: %s: %d distinct bodies" % (name, len(bodies)))
        oname, sym, body, rels, obj = hits[0]
        if len(body) != length:
            raise SystemExit("FAIL: %s is %d bytes, expected %d" % (name, len(body), length))
        fields = [{"offset": o, "width": 4, "kind": t, "addend": a, "symbol": strip(obj.sym[s][0])}
                  for o, t, s, a in rels]
        rows.append({"name": name, "compared_with": hex(target), "object": oname.split(".rcgu")[0].rsplit("-", 1)[0],
                     "symbol": sym, "offset": len(blob), "length": length,
                     "sha256": hashlib.sha256(body).hexdigest(), "relocations": fields})
        blob += body
    return rows, blob


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("out"); ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    rows, blob = extract(Path(a.out))
    if a.write:
        (PACKET / "probes.bin").write_bytes(blob)
        (PACKET / "probes.json").write_text(json.dumps({"bodies": "probes.bin", "functions": rows}, indent=1) + "\n", encoding="utf-8")
    else:
        old = json.loads((PACKET / "probes.json").read_text(encoding="utf-8"))["functions"]
        if (PACKET / "probes.bin").read_bytes() != blob or [r["sha256"] for r in old] != [r["sha256"] for r in rows]:
            raise SystemExit("FAIL: rebuilt bodies differ from probes.bin")
        if [r["relocations"] for r in old] != [r["relocations"] for r in rows]:
            raise SystemExit("FAIL: rebuilt relocation fields differ from probes.json")
    for r in rows:
        print("%-17s %4d bytes %3d relocation fields sha256 %s" % (r["name"], r["length"], len(r["relocations"]), r["sha256"][:16]))
    print("rebuild: %d probe bodies %s" % (len(rows), "written" if a.write else "reproduced"))


if __name__ == "__main__":
    main()
