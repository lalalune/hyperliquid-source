"""Callee equivalence of the reused first-party RE-010 Action serializer and deserializer windows.

A reused window credits a second #115 copy with the source body a build produced for the first copy
(the canonical: the lowest address whose record has the same compiled body and the same symbol).
Rule (h) allows that only when the copy calls the same functions. For every first-party record that
is not its own canonical, this script compares each call site that the source resolves to a symbol:

  same-address       copy and canonical call the same #115 function
  identical-body     different addresses, byte-identical callee FDE bodies
  displacement-only  equal FDE size, callee bodies equal once rip-relative and rel32 branch
                     displacements are masked
  fde-size-differs   the callees have different FDE sizes: a different function
  code-differs       equal size, the callee code differs outside displacements
  no-fde             a callee without an FDE start (cannot be compared)

A record verdict is the worst of its sites. Records whose verdict is in FAIL must not be registered
as reuse. Without arguments: recompute and compare with table.json. --write stores table.json.
--withdraw applies the table to research/byte-windows/fp-action-wire.json (removes failing windows
whose source is an RE-010 bodies.bin, relabels reuse by compiled function) and prints what it did.
"""
import argparse
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/fp-action-wire.json"
PACKETS = ("RE-010-alt-action-serializers", "RE-010-alt-action-deserializers")
CRATE = "node115_alt_trading"
ORDER = ("no-fde", "fde-size-differs", "code-differs", "displacement-only", "identical-body", "same-address")
FAIL = ("no-fde", "fde-size-differs", "code-differs")
SUFFIX = " (reused for an additional target copy of the same compiled body)"


def hx(value):
    return "%#x" % value


class Image:
    def __init__(self, data):
        if hashlib.sha256(data).hexdigest() != SHA:
            raise SystemExit("wrong target")
        self.data = data
        self.sections = [s for s in sections(data) if s["address"] and s["type"] != 8]
        self.ends = dict((r["start"], r["end"]) for r in eh_frame_records(data)[1])
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def at(self, address, size):
        for s in self.sections:
            if s["address"] <= address and address + size <= s["address"] + s["size"]:
                start = s["offset"] + address - s["address"]
                return self.data[start:start + size]
        return b""

    def body(self, start):
        return self.at(start, self.ends[start] - start) if start in self.ends else b""

    def operand(self, start, offset):
        return start + offset + 4 + struct.unpack("<i", self.at(start + offset, 4))[0]

    def masked(self, start):
        out = bytearray(self.body(start))
        for i in self.md.disasm(bytes(out), start):
            at = i.address - start
            if i.disp_offset and (i.modrm & 0xC7) == 5:
                out[at + i.disp_offset:at + i.disp_offset + 4] = bytes(4)
            if i.size == 5 and i.bytes[0] in (0xE8, 0xE9):
                out[at + 1:at + 5] = bytes(4)
        return bytes(out)


# The record this audit judged, where the packet has a newer one since.
AUDITED = {"RE-010-alt-action-serializers": HERE / "snapshot/first-serializer-record.json",
           "RE-010-alt-action-deserializers": HERE / "first-decoder-record.json"}


def load(packet, current=False):
    path = ROOT / "research/work-items" / packet / "comparison.json"
    document = json.loads((path if current else AUDITED.get(packet, path)).read_text())
    if "sources" in document:
        return [dict(document["sources"][r["source"]], **r) for r in document["records"]]
    return document["records"]


def canonical_of(records):
    first, out = dict(), dict()
    for r in sorted(records, key=lambda r: r["start"]):
        out[r["start"]] = first.setdefault((r["source_offset"], r["symbol"]), r)
    return out


def site(image, copy, canonical, field, symbol):
    a, b = image.operand(canonical, field["offset"]), image.operand(copy, field["offset"])
    sa, sb = image.ends.get(a), image.ends.get(b)
    row = dict(offset=field["offset"], kind=field["kind"], symbol=symbol, canonical_callee=hx(a),
               copy_callee=hx(b), canonical_size=sa - a if sa else None, copy_size=sb - b if sb else None,
               canonical_sha256=hashlib.sha256(image.body(a)).hexdigest() if sa else None,
               copy_sha256=hashlib.sha256(image.body(b)).hexdigest() if sb else None)
    if a == b:
        row["result"] = "same-address"
    elif not sa or not sb:
        row["result"] = "no-fde"
    elif sa - a != sb - b:
        row["result"] = "fde-size-differs"
    elif row["canonical_sha256"] == row["copy_sha256"]:
        row["result"] = "identical-body"
    elif image.masked(a) == image.masked(b):
        row["result"] = "displacement-only"
    else:
        row["result"] = "code-differs"
    return row


def table(image):
    rows = []
    for packet in PACKETS:
        records = load(packet)
        canon = canonical_of(records)
        for r in sorted(records, key=lambda r: r["start"]):
            c = canon[r["start"]]
            if CRATE not in r["symbol"] or c["start"] == r["start"]:
                continue
            sites = [site(image, r["start"], c["start"], f, w[1])
                     for f, w in zip(r["relocations"], r["refers"]) if w[0] == "symbol"]
            found = set(s["result"] for s in sites)
            verdict = next((k for k in ORDER if k in found), "no-calls")
            rows.append(dict(packet=packet, start=hx(r["start"]), end=hx(r["end"]),
                             canonical=hx(c["start"]), symbol=r["symbol"], verdict=verdict, sites=sites))
    summary = collections.Counter(r["verdict"] for r in rows)
    return dict(target_sha256=SHA, fail=list(FAIL), summary=dict(sorted(summary.items())), rows=rows)


def failing():
    """Starts of copies that may not be registered as reuse (read from the committed table)."""
    doc = json.loads((HERE / "table.json").read_text())
    return set(int(r["start"], 16) for r in doc["rows"] if r["verdict"] in doc["fail"])


def rebuild_module(packet):
    path = ROOT / "research/work-items" / packet / "rebuild.py"
    spec = importlib.util.spec_from_file_location(packet.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_packet(window):
    for p in PACKETS:
        if window["source"]["path"] == "research/work-items/" + p + "/bodies.bin":
            return p
    return None


def withdraw():
    bad = failing()
    shard = json.loads(SHARD.read_text())
    kept, removed, relabelled = [], collections.Counter(), collections.Counter()
    again = dict((p, rebuild_module(p).reused(load(p, current=True))) for p in PACKETS)
    for w in shard["windows"]:
        packet = source_packet(w)
        if packet is None:
            kept.append(w)
            continue
        if w["start"] in bad:
            removed[packet] += 1
            removed[packet + " bytes"] += w["end"] - w["start"]
            print("withdraw", hx(w["start"]), hx(w["end"]), w["id"])
            continue
        want = w["source_kind"].replace(SUFFIX, "") + (SUFFIX if w["start"] in again[packet] else "")
        if want != w["source_kind"]:
            relabelled[packet] += 1
            print("relabel", hx(w["start"]), repr(w["source_kind"]), "->", repr(want))
            w["source_kind"] = want
        kept.append(w)
    shard["windows"] = kept
    SHARD.write_text(json.dumps(shard, separators=(",", ":"), ensure_ascii=False) + "\n")
    print("withdrawn:", dict(removed))
    print("relabelled:", dict(relabelled))
    others = [w for w in kept if w["start"] in bad]
    print("failing copies still registered from other sources:", len(others),
          sum(w["end"] - w["start"] for w in others), sorted(set(w["source"]["path"] for w in others)))


def census():
    """Every registered window, in any shard, that sits on a failing copy: shard, source packet, kind."""
    bad = failing()
    count, size = collections.Counter(), collections.Counter()
    for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
        for w in json.loads(path.read_text())["windows"]:
            if w["start"] in bad:
                key = (path.name, w["source"]["path"].split("/")[2], w["source_kind"])
                count[key] += 1
                size[key] += w["end"] - w["start"]
    for key in sorted(count):
        print(count[key], size[key], *key, sep="  ")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--withdraw", action="store_true")
    parser.add_argument("--census", action="store_true")
    args = parser.parse_args()
    if args.census:
        census()
        return
    if args.withdraw:
        withdraw()
        return
    doc = table(Image(NODE.read_bytes()))
    text = json.dumps(doc, indent=1) + "\n"
    if args.write:
        (HERE / "table.json").write_text(text)
    elif (HERE / "table.json").read_text() != text:
        raise SystemExit("table.json differs from the recomputed table")
    sizes = collections.Counter()
    for r in doc["rows"]:
        sizes[r["verdict"]] += int(r["end"], 16) - int(r["start"], 16)
    for k, n in doc["summary"].items():
        print("%s: %d copies, %d B" % (k, n, sizes[k]))
    print("sites:", dict(collections.Counter(s["result"] for r in doc["rows"] for s in r["sites"])))


if __name__ == "__main__":
    main()
