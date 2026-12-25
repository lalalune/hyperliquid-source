"""Place two tower 0.4.13 MapFuture::poll_ready instances (0x2e4c670, 0x2e4c680) through their BoxCloneService vtables.

Reads files only. bodies.bin is the 3-byte body that harness/ (axum 0.6.20, tower 0.4.13, Rust 1.95.0, release,
ThinLTO, 16 codegen units) compiled for <MapFuture<S,F> as Service<R>>::poll_ready; build.log records the build.
A tower BoxCloneService trait object vtable is (drop, size, align, poll_ready, call, clone_box).
Usage: python3 match.py   (writes census.json)
"""
import bisect
import glob
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SLOTS = ["drop", "size", "align", "poll_ready", "call", "clone_box"]
CASES = [
    (0x2E4C670, 0x6451398, "tower 0.4.13 <MapFuture<MapResponse<ServiceFn<axum MethodRouter default 405 fallback closure>, into_response>, BoxCloneService::new closure> as Service<Request<Body>>>::poll_ready (0x2e4c670), slot +24 of the ZST BoxCloneService vtable 0x6451398 (tower 0.4 BoxCloneService, so axum 0.6/0.7; harness axum 0.6.20, minor version not fixed by these bytes)",
     "Rust 1.95.0 ThinLTO probe: axum 0.6.20 MethodRouter::new + tower 0.4.13 from crates.io source (harness/); compiled body of the same generic instance"),
    (0x2E4C680, 0x6451368, "tower 0.4.13 <MapFuture<MapResponse<S, into_response>, BoxCloneService::new closure> as Service<Request<Body>>>::poll_ready (0x2e4c680), S = the 32-byte RPC route service of BoxCloneService vtable 0x6451368 (S not rebuilt; its poll_ready is Ready(Ok(())))",
     "compiled body of tower 0.4.13 MapFuture::poll_ready (harness/, 405 fallback instance) reused for a sibling instance whose inner service S was not rebuilt"),
]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if digest(raw) != SHA:
        raise SystemExit("target SHA-256 mismatch")
    parts = [s for s in sections(raw) if s["address"]]
    (text,) = [s for s in parts if s["name"] == ".text"]
    (rela,) = [s for s in parts if s["name"] == ".rela.dyn"]
    ends = dict((f["start"], f["end"]) for f in fde_extents(raw)[1] if f["section"] == ".text")
    relative = {}
    for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
        o, info, a = struct.unpack_from("<QQq", raw, at)
        if info == 8:
            relative[o] = a

    def word(va):
        for s in parts:
            if s["address"] <= va < s["address"] + s["size"] and s["name"] not in (".bss", ".tbss"):
                return struct.unpack_from("<Q", raw, s["offset"] + va - s["address"])[0]
        raise SystemExit("no section for 0x%x" % va)

    windows = []
    for f in [str(ROOT / "research/byte-windows.json")] + sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
        for w in json.loads(Path(f).read_text()).get("windows", []):
            if w.get("target") == "node115" and not w["id"].startswith("node115-i11389-tower-mapfuture-poll-ready-"):
                windows.append((w["start"], w["end"], w["id"], w.get("label", "")))
    windows.sort()
    starts = [w[0] for w in windows]

    def owner(a):
        i = bisect.bisect_right(starts, a) - 1
        return windows[i] if i >= 0 and windows[i][0] <= a < windows[i][1] else None

    body = (HERE / "bodies.bin").read_bytes()
    lines = ["source bodies.bin %s sha256 %s (harness <MapFuture<S,F> as Service<R>>::poll_ready, see build.log)" % (body.hex(), digest(body))]
    records, good = [], body == bytes.fromhex("31c0c3")
    for start, vt, label, kind in CASES:
        tgt = raw[text["offset"] + start - text["address"]:][:3]
        slots = []
        for k, name in enumerate(SLOTS):
            va = vt + 8 * k
            val = relative.get(va)
            slots.append(dict(slot=name, at=hex(va), value=hex(val) if val is not None else hex(word(va)), relative=val is not None))
        fn_slots = [s for s in slots if s["relative"]]
        named = {s["slot"]: owner(int(s["value"], 16)) for s in fn_slots}
        ok = (tgt == body and ends.get(start) == start + 3 and relative.get(vt + 24) == start
              and owner(start) is None and all(named.get(n) for n in ("call", "clone_box")))
        good = good and ok
        lines.append("0x%x fde_end %s target %s raw_equal %s already_registered %s" % (start, hex(ends.get(start, 0)), tgt.hex(), tgt == body, owner(start) is not None))
        for s in slots:
            n = named.get(s["slot"])
            lines.append("  vtable 0x%x %-10s %s%s%s" % (vt, s["slot"], s["value"], " (RELATIVE)" if s["relative"] else "", " -> %s: %s" % (n[2], n[3][:110]) if n else ""))
        records.append(dict(start=start, end=start + 3, source_offset=0, source_body_sha256=digest(body), body_sha256=digest(tgt),
                            raw_equal=tgt == body, relocations=[], vtable=hex(vt), slots=slots, label=label, source_kind=kind))
    lines.append("%d windows, %d bytes, %d raw-equal bytes" % (len(records), 3 * len(records), 3 * len(records) if good else 0))
    print("\n".join(lines))
    if not good:
        raise SystemExit("comparison failed")
    (HERE / "census.json").write_text(json.dumps(dict(records=records), indent=1) + "\n")


if __name__ == "__main__":
    main()
