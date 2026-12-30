"""RE-010 #3924. Unplaced compiler bodies for action-dispatch windows that were registered with placed fields.

For each listed window the committed placed body (source .hex) has its declared relocation fields
zeroed; the result must hash to the rebuilt compiler body sha256 that the packet recorded when it
compiled the source. That body becomes the window source and the fields become declared relocations,
so field bytes count as relocation bytes, not raw-equal bytes. Destinations are decoded from the
target for reference only (not compared).
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARD = ROOT / "research/byte-windows/fp-action-dispatch.json"
NODE = ROOT / "artifacts/node/115/hl-node"
PACKETS = ["token-keys-58693a0", "asset-keys-285c210", "reserve-weight-handlers", "result-wrap-handlers",
           "user-flag-entry-532fc60", "name-length-5342d80", "name-stamp-532ebc0", "link-pair-58c06e0",
           "spec-clone-58c39e0", "class-gate-52562e0"]
KINDS = (2, 4, 9, 41, 42)
PLACED = {
    0x283cbf0: "research/work-items/RE-010-node115-token-keys-58693a0/rebuilt-283cbf0.hex",
    0x58693a0: "research/work-items/RE-010-node115-token-keys-58693a0/rebuilt.hex",
    0x285c210: "research/work-items/RE-010-node115-asset-keys-285c210/rebuilt.hex",
    0x58c08c0: "research/work-items/RE-010-node115-asset-keys-285c210/rebuilt-58c08c0.hex",
    0x285e2d0: "research/work-items/RE-010-node115-reserve-weight-handlers/285e2d0.hex",
    0x58c2300: "research/work-items/RE-010-node115-reserve-weight-handlers/58c2300.hex",
    0x58c23a0: "research/work-items/RE-010-node115-reserve-weight-handlers/58c23a0.hex",
    0x273fdb0: "research/work-items/RE-010-node115-result-wrap-handlers/273fdb0.hex",
    0x534bc90: "research/work-items/RE-010-node115-result-wrap-handlers/534bc90.hex",
    0x534bd60: "research/work-items/RE-010-node115-result-wrap-handlers/534bd60.hex",
    0x543ae20: "research/work-items/RE-010-node115-result-wrap-handlers/543ae20.hex",
    0x532fc60: "research/work-items/RE-010-node115-user-flag-entry-532fc60/532fc60.hex",
    0x5342d80: "research/work-items/RE-010-node115-name-length-5342d80/5342d80.hex",
    0x532ebc0: "research/work-items/RE-010-node115-name-stamp-532ebc0/532ebc0.hex",
    0x58c06e0: "research/work-items/RE-010-node115-link-pair-58c06e0/58c06e0.hex",
    0x58c39e0: "research/work-items/RE-010-node115-spec-clone-58c39e0/58c39e0.hex",
    0x52562e0: "research/work-items/RE-010-node115-class-gate-52562e0/52562e0.hex",
}


def require(ok, msg):
    if not ok:
        raise SystemExit("unplaced-relocations: " + msg)


def digest(b):
    return sha256(b).hexdigest()


def rebuilt_entries(o):
    if isinstance(o, dict):
        if isinstance(o.get("relocations"), list) and isinstance(o.get("sha256"), str):
            yield o
        for v in o.values():
            yield from rebuilt_entries(v)
    elif isinstance(o, list):
        for v in o:
            yield from rebuilt_entries(v)


def unplace(body, rel):
    out = bytearray(body)
    for r in rel:
        require(r["kind"] in KINDS and r["addend"] == -4, "unsupported relocation")
        out[r["offset"]:r["offset"] + 4] = bytes(4)
    return bytes(out)


class Image:
    def __init__(self, blob):
        require(digest(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node #115 digest")
        self.blob = blob
        shoff, = struct.unpack_from("<Q", blob, 0x28)
        shentsize, shnum = struct.unpack_from("<HH", blob, 0x3A)
        self.sections = []
        for i in range(shnum):
            _, _, _, addr, off, size = struct.unpack_from("<IIQQQQ", blob, shoff + i * shentsize)
            if addr:
                self.sections.append((addr, off, size))

    def bytes(self, va, n):
        for addr, off, size in self.sections:
            if addr <= va and va + n <= addr + size:
                return self.blob[off + va - addr: off + va - addr + n]
        require(False, "unmapped %#x" % va)


def candidate_for(window, evidence):
    """Follow promotions back to the requested evidence without changing target identity."""
    identity = ("id", "target", "component", "start", "end", "target_body_sha256")
    while window["evidence"] != evidence:
        prior = window.get("prior_candidate")
        require(isinstance(prior, dict), "missing original candidate for " + window["id"])
        require(all(prior.get(k) == window[k] for k in identity),
                "prior candidate target mismatch for " + window["id"])
        window = prior
    return window


def original_window(window):
    evidence = Path(PLACED[window["start"]]).with_name("records.json")
    return candidate_for(window, evidence.as_posix())


def windows():
    active = json.loads(SHARD.read_text(encoding="utf-8"))["windows"]
    data = [original_window(w) for w in active if w["start"] in PLACED]
    require(len(data) == len(PLACED) and {w["start"] for w in data} == PLACED.keys(),
            "missing or duplicate original windows")
    out = []
    for p in PACKETS:
        ev = "research/work-items/RE-010-node115-%s/records.json" % p
        rows = sorted((w for w in data if w["evidence"] == ev), key=lambda w: w["start"])
        require(rows, "no windows for " + p)
        out.append((p, ev, rows))
    return out


def run(image):
    records = []
    for p, ev, rows in windows():
        entries = list(rebuilt_entries(json.loads((ROOT / ev).read_text(encoding="utf-8"))))
        for w in rows:
            src = dict(path=PLACED[w["start"]])
            placed = bytes.fromhex((ROOT / src["path"]).read_text(encoding="utf-8"))
            require(len(placed) == w["end"] - w["start"], "placed length %#x" % w["start"])
            native = image.bytes(w["start"], w["end"] - w["start"])
            require(digest(native) == w["target_body_sha256"], "target digest %#x" % w["start"])
            hits = [e for e in entries if digest(unplace(placed, e["relocations"])) == e["sha256"]]
            require(len({h["sha256"] for h in hits}) == 1, "rebuilt body for %#x" % w["start"])
            e = hits[0]
            body = unplace(placed, e["relocations"])
            fields = []
            for r in e["relocations"]:
                o = r["offset"]
                value, = struct.unpack_from("<i", native, o)
                fields.append(dict(offset=o, width=4, kind=r["kind"], addend=r["addend"], symbol=r["symbol"],
                                   destination=hex(w["start"] + o + value - r["addend"])))
            masked = {i for f in fields for i in range(f["offset"], f["offset"] + 4)}
            diff = {i for i, (a, b) in enumerate(zip(body, native)) if a != b}
            require(diff <= masked, "difference outside relocation fields at %#x" % w["start"])
            records.append(dict(id=w["id"], packet=p, start=w["start"], end=w["end"], source_offset=0,
                                source_body_sha256=digest(body), rebuilt_sha256=e["sha256"],
                                placed_source=src["path"], raw_equal_bytes=len(body) - len(diff),
                                relocation_bytes=len(masked), relocations=fields, body=body))
    return records


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args(argv)
    image = Image(NODE.read_bytes())
    records = run(image)
    bodies = HERE / "bodies"
    out = []
    for r in records:
        path = bodies / ("%x.hex" % r["start"])
        text = r.pop("body").hex() + "\n"
        if args.write:
            bodies.mkdir(exist_ok=True)
            path.write_text(text, encoding="utf-8")
        else:
            require(path.read_text(encoding="utf-8") == text, "stale body %s" % path.name)
        out.append(r)
    doc = json.dumps(dict(node_sha256=digest(image.blob), packets=PACKETS, records=out), indent=1) + "\n"
    if args.write:
        (HERE / "relocations.json").write_text(doc, encoding="utf-8")
    else:
        require((HERE / "relocations.json").read_text(encoding="utf-8") == doc, "relocations.json is stale")
    if args.register:
        data = json.loads(SHARD.read_text(encoding="utf-8"))
        rel = str((HERE / "relocations.json").relative_to(ROOT))
        by_id = {r["id"]: (i, r) for i, r in enumerate(out)}
        for w in data["windows"]:
            # A historical replay must never demote a newer placement.
            if w["id"] in by_id and original_window(w) is w:
                i, r = by_id[w["id"]]
                w["source"] = dict(path=str((bodies / ("%x.hex" % r["start"])).relative_to(ROOT)), encoding="hex",
                                   offset=0, length=r["end"] - r["start"], body_sha256=r["source_body_sha256"])
                w["relocations"] = dict(path=rel, pointer=["records", i, "relocations"])
                w["boundary_basis"] = w["boundary_basis"].split(";")[0] + (
                    "; unplaced rebuilt body with %d declared relocation fields (destinations decoded from the "
                    "target, not compared)" % len(r["relocations"]))
        SHARD.write_text(json.dumps(data, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps(dict(windows=len(out), bytes=sum(r["end"] - r["start"] for r in out),
                          raw_equal=sum(r["raw_equal_bytes"] for r in out),
                          relocation=sum(r["relocation_bytes"] for r in out))))
    for r in out:
        print("%s %#x %d/%d raw, %d reloc fields" % (r["packet"], r["start"], r["raw_equal_bytes"],
                                                     r["end"] - r["start"], len(r["relocations"])))


if __name__ == "__main__":
    sys.exit(main())
