"""Compare a third family of rayon-core fork-join instantiations with unregistered complete node #115 FDEs.

The matcher, the exact relocation and TLS rules, the dependency-symbol gate and the panic Location gate are those
of RE-002-node115-deps-wave-join, applied as in RE-002-node115-deps-wave-join-owners. Only the probe, the packet paths and the per-field destinations are new.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   select from build.sh output; BUILD2 must reproduce BUILD
"""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("deps_wave_join", HERE.parent / "RE-002-node115-deps-wave-join/census.py")
join = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(join)
require = join.require
first_owner = join.owner


def owner(symbol):
    return None if "cold_install" in symbol else first_owner(symbol)


join.HERE, join.REL, join.PREFIX, join.owner = HERE, HERE.relative_to(join.ROOT).as_posix(), "node115-deps-wave-install-", owner


def relative_slots(data):
    """R_X86_64_RELATIVE and symbol slots of the dynamic relocation table: address -> destination or None."""
    offset, = struct.unpack_from("<Q", data, 0x28)
    count, = struct.unpack_from("<H", data, 0x3C)
    slots = {}
    for i in range(count):
        _, kind, _, _, start, size, *_ = struct.unpack_from("<IIQQQQIIQQ", data, offset + 64 * i)
        if kind == 4:
            for at, info, addend in struct.iter_unpack("<QQq", data[start:start + size]):
                slots[at] = addend if info & 0xFFFFFFFF == 8 else None
    return slots


def destinations(doc):
    """Where every relocation field of every record points in #115: slot and, behind it, the linked address."""
    data, _, _, _, shift = join.image()
    slots, found = relative_slots(data), []
    for r in doc["records"]:
        row = []
        for f in r["relocations"]:
            at = r["start"] + f["offset"]
            value = int.from_bytes(data[at + shift:at + shift + 4], "little", signed=True)
            if f["kind"] in (22, 23):
                row.append(dict(offset=f["offset"], thread_offset=value))
                continue
            va = at - f["addend"] + value
            row.append(dict(offset=f["offset"], address=va, **({"slot_value": slots[va]} if f["kind"] in (9, 41, 42) else {})))
        found.append(row)
    return found


def verify(doc, blob):
    totals = join.verify(doc, blob)
    require([r["destinations"] for r in doc["records"]] == destinations(doc), "destinations")
    return totals


def main(argv):
    if argv[:1] == ["--write"]:
        registry = join.load_registry(join.ROOT)
        results = [join.select(b, registry) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        blob, doc = results[0]
        for record, row in zip(doc["records"], destinations(doc)):
            record["destinations"] = row
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
        print(len(results), "identical builds;", "excluded", doc["excluded"])
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes())))
    count, size = Counter(), Counter()
    for r in doc["records"]:
        count[r["crate"]] += 1
        size[r["crate"]] += r["end"] - r["start"]
    print("by crate", {k: (count[k], size[k]) for k in sorted(count)})


if __name__ == "__main__":
    main(sys.argv[1:])
