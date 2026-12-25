"""Compare the log 0.4.28 NopLogger probe (bodies.bin, tables.bin, probe.json) with node 115. Reads files only.

Usage: python3 match.py               verify and print the comparison (writes census.json and data.json)
       python3 match.py --register-data   also write the data windows shard and pin its evidence
"""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
VTABLE = 0x6494520
LOGGER = 0x64fdbd0
SHARD = "research/data-windows/dep-vendored-crates-log-noplogger.json"
KIND = "Rust 1.95.0 ThinLTO probe (log 0.4.28 from crates.io, Cargo.lock in probe/), post-LTO object"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Node:
    def __init__(self):
        self.raw = raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if digest(raw) != SHA:
            raise SystemExit("target SHA-256 mismatch")
        self.parts = [s for s in sections(raw) if s["address"]]
        self.ends = dict((f["start"], f["end"]) for f in fde_extents(raw)[1] if f["section"] == ".text")
        (rela,) = [s for s in self.parts if s["name"] == ".rela.dyn"]
        self.relative = {}
        for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
            o, info, a = struct.unpack_from("<QQq", raw, at)
            if info == 8:
                self.relative[o] = a

    def section(self, va):
        for s in self.parts:
            if s["address"] <= va < s["address"] + s["size"]:
                return s
        raise SystemExit("unmapped " + hex(va))

    def read(self, va, size):
        s = self.section(va)
        at = s["offset"] + va - s["address"]
        return self.raw[at:at + size]

    def loads(self, target):
        s = self.section(0x1419300)
        text = self.raw[s["offset"]:s["offset"] + s["size"]]
        hits = []
        for m in re.finditer(rb"[\x48\x4c][\x8b\x8d\x39\x3b\x89][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text, re.S):
            i = m.start()
            if s["address"] + i + 7 + struct.unpack_from("<i", text, i + 3)[0] == target:
                hits.append(s["address"] + i)
        return hits


def main(register_data):
    node = Node()
    probe = json.loads((HERE / "probe.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes()
    tables = (HERE / "tables.bin").read_bytes()
    lines, ok = [], True
    vt, logger0, logger1 = probe["data"]
    want = tables[vt["offset"]:vt["offset"] + vt["length"]]
    got = node.read(VTABLE, vt["length"])
    lines.append("vtable 0x%x %d B raw_equal %s (drop null, size 0, align 1, %d pointer slots)" % (
        VTABLE, len(got), got == want, len(vt["relocations"])))
    ok &= got == want
    by_symbol = {}
    for r in vt["relocations"]:
        slot = VTABLE + r["offset"]
        addend = node.relative.get(slot)
        by_symbol[r["symbol"]] = addend
        lines.append("  slot 0x%x -> %s %s" % (slot, hex(addend) if addend else None, r["symbol"].split("$GT$")[1][:12]))
        ok &= addend is not None and r["addend"] == 0
    records = []
    for f in probe["functions"]:
        start = by_symbol[f["symbol"]]
        body = bodies[f["offset"]:f["offset"] + f["length"]]
        end = node.ends.get(start)
        tgt = node.read(start, f["length"])
        equal = end == start + f["length"] and tgt == body and not f["relocations"]
        ok &= equal
        lines.append("function 0x%x %d B fde_end %s raw_equal %s %s" % (start, f["length"], hex(end) if end else None, tgt == body, f["symbol"]))
        records.append(dict(start=start, end=start + f["length"], source_offset=f["offset"], source_body_sha256=digest(body), symbol=f["symbol"], offset=f["offset"],
                            length=f["length"], body_sha256=digest(body), raw_equal=equal, relocations=[]))
    lg_want = tables[logger0["offset"]:logger1["offset"] + logger1["length"]]
    lg_got = node.read(LOGGER, len(lg_want))
    slot = LOGGER + logger1["offset"] - logger0["offset"]
    ok &= lg_got == lg_want and node.relative.get(slot) == VTABLE and not logger0["relocations"]
    lines.append("LOGGER 0x%x %d B raw_equal %s; .1 slot 0x%x -> %s (vtable)" % (
        LOGGER, len(lg_got), lg_got == lg_want, slot, hex(node.relative.get(slot, 0))))
    for va in (LOGGER, slot):
        hits = node.loads(va)
        lines.append("  rip-relative loads of 0x%x: %d (first %s)" % (va, len(hits), ", ".join(hex(h) for h in hits[:4])))
    lines.append("%d windows, %d bytes, %d raw-equal bytes; data %d B" % (
        len(records), sum(r["length"] for r in records), sum(r["length"] for r in records if r["raw_equal"]), len(want) + len(lg_want)))
    print("\n".join(lines))
    if not ok:
        raise SystemExit("comparison failed")
    (HERE / "census.json").write_text(json.dumps(dict(records=records), indent=1) + "\n")
    data = [
        dict(id="node115-i11389-log-noplogger-vtable-%x" % VTABLE, target="node115", component="foundation",
             dependency="vendored-crates", section=node.section(VTABLE)["name"], address=VTABLE, size=len(want),
             label="log 0.4.28 dyn Log vtable of log::NopLogger (drop null, size 0, align 1, enabled/log/flush), slot addends from #115 .rela.dyn checked against the probe relocations",
             target_body_sha256=digest(got), table=dict(offset=vt["offset"], length=vt["length"]),
             relocations=[dict(offset=r["offset"], width=8, kind=8, addend=node.relative[VTABLE + r["offset"]], symbol=r["symbol"])
                          for r in vt["relocations"]]),
        dict(id="node115-i11389-log-logger-static-%x" % LOGGER, target="node115", component="foundation",
             dependency="vendored-crates", section=node.section(LOGGER)["name"], address=LOGGER, size=len(lg_want),
             label="log 0.4.28 static mut LOGGER: &dyn Log = &NopLogger, split by LLVM into .0 (ZST data pointer 1) and .1 (vtable pointer, #115 .rela.dyn addend = the NopLogger vtable)",
             target_body_sha256=digest(lg_got), table=dict(offset=logger0["offset"], length=len(lg_want)),
             relocations=[dict(offset=8, width=8, kind=8, addend=node.relative[slot], symbol=logger1["relocations"][0]["symbol"])]),
    ]
    (HERE / "data.json").write_text(json.dumps(dict(windows=data), indent=1) + "\n")
    if register_data:
        write_data(data)


def write_data(data):
    pins = {}
    for name in ("tables.bin", "data.json"):
        pins["%s/%s" % (REL, name)] = digest((HERE / name).read_bytes())
    rows = []
    for k, w in enumerate(data):
        t = w.pop("table")
        w.pop("relocations")
        w.update(source=dict(path=REL + "/tables.bin", encoding="binary", offset=t["offset"], length=t["length"],
                             body_sha256=digest((HERE / "tables.bin").read_bytes()[t["offset"]:t["offset"] + t["length"]])),
                 source_kind=KIND, boundary_basis="Complete relocatable input sections of the probe (contiguous in #115)",
                 evidence=REL + "/data.json", relocations=dict(path=REL + "/data.json", pointer=["windows", k, "relocations"]))
        rows.append(w)
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=rows), indent=1) + "\n")
    index = ROOT / "research/data-windows.json"
    doc = json.loads(index.read_text())
    if SHARD not in doc["shards"]:
        doc["shards"].append(SHARD)
    doc["evidence_sha256"].update(pins)
    index.write_text(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main("--register-data" in sys.argv[1:])
