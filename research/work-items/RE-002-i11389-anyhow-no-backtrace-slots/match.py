"""Place the anyhow 1.0.86 no_backtrace copy at 0x16d4500 through its ErrorVTable slots. Reads files only.

The compiled body is the one RE-009-i3910-rocksdb-error-vtables rebuilt (bodies.bin offset 242, 3 B);
its ErrorVTable there has six slots: object_drop, object_ref, object_boxed, object_downcast,
object_drop_rest, object_backtrace (no_backtrace at offset 40).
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
SOURCE = "research/work-items/RE-009-i3910-rocksdb-error-vtables"
START = 0x16D4500
NAMES = ["object_drop", "object_ref", "object_boxed", "object_downcast", "object_drop_rest", "object_backtrace"]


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
    comparison = json.loads((ROOT / SOURCE / "comparison.json").read_text())
    (ref,) = [r for r in comparison["records"] if "no_backtrace" in json.dumps(r)]
    body = (ROOT / SOURCE / "bodies.bin").read_bytes()[242:245]
    tgt = raw[text["offset"] + START - text["address"]:][:3]
    (HERE / "bodies.bin").write_bytes(body)
    lines = ["source %s/bodies.bin[242:245] %s (%s)" % (SOURCE, body.hex(), ref.get("symbol", ref.get("name", "no_backtrace"))[:60]),
             "0x%x fde_end %s target %s raw_equal %s" % (START, hex(ends.get(START, 0)), tgt.hex(), tgt == body)]
    windows = []
    for f in ["research/byte-windows.json"] + sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
        for w in json.loads(Path(ROOT / f).read_text()).get("windows", []):
            if w.get("target") == "node115":
                windows.append((w["start"], w["end"], w["id"], w.get("label", "")))
    windows.sort()
    starts = [w[0] for w in windows]

    def owner(a):
        i = bisect.bisect_right(starts, a) - 1
        return windows[i] if i >= 0 and windows[i][0] <= a < windows[i][1] else None

    slots = sorted(o for o, a in relative.items() if a == START)
    tables = []
    for slot in slots:
        base = slot - 40
        row = [relative.get(base + 8 * k) for k in range(6)]
        named = [owner(a) for a in row[:5]]
        ok = all(row) and all(n and "anyhow" in n[3] or n and "object_" in n[3] for n in named)
        missing = [hex(a) for a, n in zip(row[:5], named) if not n]
        tables.append(dict(vtable=hex(base), slots=[hex(a) if a else None for a in row], anyhow_slots_registered=ok, unregistered=missing))
        lines.append("ErrorVTable 0x%x slot +40 -> 0x%x; slots 0-4 %s registered anyhow windows: %s%s" % (
            base, START, " ".join(hex(a) for a in row[:5]), ok, " (unregistered: %s)" % ", ".join(missing) if missing else ""))
    good = tgt == body and ends.get(START) == START + 3 and len(tables) >= 1 and any(t["anyhow_slots_registered"] for t in tables)
    lines.append("1 window, 3 bytes, %d raw-equal bytes, %d ErrorVTables" % (3 if good else 0, len(tables)))
    print("\n".join(lines))
    if not good:
        raise SystemExit("comparison failed")
    rec = dict(start=START, end=START + 3, source_offset=0, source_body_sha256=digest(body), body_sha256=digest(body), raw_equal=True, relocations=[], tables=tables)
    (HERE / "census.json").write_text(json.dumps(dict(records=[rec]), indent=1) + "\n")


if __name__ == "__main__":
    main()
