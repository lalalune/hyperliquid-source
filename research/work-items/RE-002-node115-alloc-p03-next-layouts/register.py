"""Write the registry shard for records.json and pin the evidence digests (--write), or check that both are current."""
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from packet_files import unchanged  # noqa: E402

ITEM = "research/work-items/RE-002-node115-alloc-p03-next-layouts"
SHARD = "research/byte-windows/rust-alloc-p03-next-layouts.json"
CORE = re.compile(r"_RINvNtC\w+?_4core3ptr13drop_in_place|_R\w*?_4core5slice4sort")
OWN = re.compile(r"_R(?:INv|NvMs[0-9A-Za-z]*_Nt|INvMs[0-9A-Za-z]*_Nt)15alloc_p03_nexts")


# Owners shown by the caller: 0x35be0b0 searches the Hip3 sub-deployer (action, address) set of dex-registry.
COMPONENT = {0x35be0b0: "dex-registry"}


# Extents registered on main by source rebuilds that carry the node type names (RE-010-i3919-exchange-state-readers:
# 0x3651d70, 0x36537b0; RE-008-staking-json-newtype-readers: 0x36571a0). They stay in records.json as reproduced
# bodies but are not registered from this packet, so no extent is credited twice.
ELSEWHERE = {0x3651d70, 0x36537b0, 0x36571a0}


PATHS = (("5btree17dedup_sorted_iter", "DedupSortedIter"), (r"5btree3mapINt\w{1,4}_8IntoIter", "btree_map::IntoIter"),
         ("9vec_deque9into_iter", "vec_deque::IntoIter"), ("9vec_deque", "VecDeque"), ("5btree", "BTreeMap"),
         ("3vec9into_iter", "vec::IntoIter"), ("3vec", "Vec"), ("6option6Option", "Option"), ("5L1Map", "L1Map"),
         ("15alloc_p03_nexts", "row"))


def subject(symbol):
    """The item whose code this is: the first known path in the mangled name, before any type argument of it."""
    first = min((found.start(), i) for i, (mark, _) in enumerate(PATHS) if (found := re.search(mark, symbol)))
    name = PATHS[first[1]][1]
    for guard in ("9DropGuard", "7Dropper"):
        if guard in symbol:
            name += "::"+guard[1:]
    return name


def attribution(function):
    symbol, kind = function["symbol"].split(":", 1)[-1], function["kind"]
    if OWN.match(symbol):
        return None, "L1Map %s for a row layout read from the node [stand-in types]" % kind.removeprefix("map_")
    if CORE.match(symbol):
        what = "%s of %s" % (kind, subject(symbol)) if kind == "drop_in_place" else kind
        return "rust-core", "core (rustc-1.95.0-sysroot) %s for a row layout read from the node [stand-in types]" % what
    return "rust-alloc", ("alloc (rustc-1.95.0-sysroot) %s::%s for a row layout read from the node [stand-in types]"
                          % (subject(symbol), kind))


def windows(root=Path(".")):
    report = json.loads((root / ITEM / "records.json").read_text(encoding="utf-8"))
    out = []
    for i, r in enumerate(report["records"]):
        if r["start"] in ELSEWHERE:
            continue
        f = report["functions"][r["function"]]
        crate, label = attribution(f)
        row = {"id": "node115-alloc-p03-nexts-%x" % r["start"], "label": label + " (0x%x)" % r["start"],
               "component": COMPONENT.get(r["start"], "info-api" if f["kind"] == "dedup_by" else "foundation"), "target": "node115", "start": r["start"], "end": r["end"],
               "target_body_sha256": r["target_body_sha256"],
               "source": {"path": ITEM + "/bodies.bin", "encoding": "binary", "offset": f["source_offset"],
                          "length": f["length"], "body_sha256": r["source_body_sha256"]},
               "source_kind": "sysroot-crate rebuild" if crate else "Rust 1.95.0 L1Map source rebuild",
               "boundary_basis": "Complete #115 .eh_frame FDE equals the Rust 1.95.0 ThinLTO function outside its relocation "
                                 "fields; exception tables and referenced constants are equal and every operand resolves "
                                 "consistently. Callee bodies are not compared",
               "evidence": ITEM + "/records.json",
               "relocations": {"path": ITEM + "/records.json", "pointer": ["records", i, "relocations"]}
               if r["relocations"] else None}
        if crate:
            row["dependency"] = crate
        out.append(row)
    return out


def main():
    shard = json.dumps({"schema_version": 1, "windows": windows()}, separators=(",", ":"), ensure_ascii=False) + "\n"
    digests = {"%s/%s" % (ITEM, n): hashlib.sha256(Path(ITEM, n).read_bytes()).hexdigest()
               for n in ("records.json", "bodies.bin")}
    registry = Path("research/byte-windows.json")
    reg = json.loads(registry.read_text(encoding="utf-8"))
    if "--write" in sys.argv:
        Path(SHARD).write_text(shard, encoding="utf-8")
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        reg["evidence_sha256"].update(digests)
        pretty = registry.read_text(encoding="utf-8").startswith("{\n")  # keep the layout the file has
        registry.write_text((json.dumps(reg, indent=2, ensure_ascii=False) if pretty
                             else json.dumps(reg, separators=(",", ":"), ensure_ascii=False)) + "\n", encoding="utf-8")
    if not unchanged(SHARD, shard.encode()):
        raise SystemExit("the shard is stale")
    if SHARD not in reg["shards"] or any(reg["evidence_sha256"].get(k) != v for k, v in digests.items()):
        raise SystemExit("the registry does not pin this packet")
    print("windows", len(json.loads(shard)["windows"]), "shard ok")


if __name__ == "__main__":
    main()
