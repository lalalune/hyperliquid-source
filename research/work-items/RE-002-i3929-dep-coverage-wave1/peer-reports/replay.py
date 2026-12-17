"""Static #115 DW1 checks on both pinned reports and detached corruptions."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from dw1_reports import ACTIONS, DECODER, DW1Reports, TARGET, digest
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError("enable assertions")
work = ROOT / "research/work-items"
packet = Path(__file__).resolve().parent.parent
prefix = "node115-i3929-dw1-"
registry = load_registry(ROOT)
reader = DW1Reports(ROOT, packet, registry, prefix)
reader.originals()
print("Linux x86-64 node #115", TARGET, "active", len(reader.active), "DW1", len(reader.mine))
assert len(reader.active) == 108 and len(reader.mine) == 122
fdes = {(r["start"], r["end"]): r["fde"] for r in fde_extents(reader.image)[1] if r["section"] == ".text"}
ledger = []
distinct = set()
tables = entries = 0


def controls(path, raw, doc, index):
    row = doc["records"][index]
    key = row["start"], row["end"]
    assert not reader.repeats(path, raw + b" ", doc)
    assert not reader.repeats(path.with_name("other.json"), raw, doc)
    assert not reader.repeats(path, raw, dict(doc, target_sha256="0"*64))
    ref = str(path.relative_to(ROOT))
    pin = reader.pins[ref]
    reader.pins[ref] = "0"*64
    assert not reader.repeats(path, raw, doc)
    reader.pins[ref] = pin
    for change in (dict(start=key[0]+1), dict(end=key[1]-1)):
        assert not reader.repeats(path, raw, dict(doc, records=[{**row, **change}]))
    live = reader.active[key]
    for change in (dict(start=key[0]+1), dict(end=key[1]-1), dict(id="foreign"), dict(component="other"),
                   dict(target="other"), dict(target_body_sha256="0"*64), dict(dependency="other"),
                   dict(source=dict(live["source"], offset=live["source"]["offset"]+1)),
                   dict(relocations=dict(live["relocations"], pointer=["records", -1, "relocations"]))):
        reader.active[key] = {**live, **change}
        assert reader.owner(key) is None
    reader.active[key] = live
    own, body, target = reader.owner(key)
    off = next(i for i in range(len(body)) if all(
        not f["offset"] <= i < f["offset"]+f["width"] for f in own["relocations"]))
    bad = bytearray(body)
    bad[off] ^= 1
    assert not compare(bad, target, own["relocations"])["relocation_qualified"]
    name = str(path.relative_to(work))
    if name == DECODER:
        src = doc["sources"][row["source"]]
        for change in (dict(source_offset=src["source_offset"]+1), dict(relocations=[])):
            changed = dict(doc, sources=[{**src, **change}])
            assert not reader.same(name, changed, dict(row, source=0), own, body, target)
        print("REJECT 18 controls", name, index)
    else:
        for change in (dict(own=False), dict(raw_equal=row["raw_equal"]+1)):
            assert not reader.same(name, doc, {**row, **change}, own, body, target)
        fields = doc["models"][row["model"]]["fields"]
        for i, field in enumerate(fields):
            if "table" not in field:
                continue
            changed = list(fields)
            changed[i] = dict(field, table=[field["table"][0]+1, *field["table"][1:]])
            assert not reader.action_tables(row["start"], target, own["relocations"], changed)
            changed = list(own["relocations"])
            changed[i] = dict(changed[i], addend=changed[i]["addend"]+4)
            assert not reader.action_tables(row["start"], target, changed, fields)
        print("REJECT 30 controls", name, index)


for name, count in ((DECODER, 42), (ACTIONS, 3)):
    path = work / name
    raw = path.read_bytes()
    doc = json.loads(raw)
    matched = reader.repeats(path, raw, doc)
    print(name, digest(raw), "matched", len(matched))
    assert len(matched) == count
    for index in sorted(matched):
        r = doc["records"][index]
        key = start, end = r["start"], r["end"]
        i, own = reader.mine[key]
        _, body, target = reader.owner(key)
        assert [w["id"] for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < end and w["end"] > start] == [own["id"]]
        if name == DECODER:
            src = doc["sources"][r["source"]]
            source = f'sources/{r["source"]}+{src["source_offset"]}'
        else:
            model = doc["models"][r["model"]]
            source = f'models/{r["model"]}'
            bound = reader.action_tables(start, target, own["relocations"], model["fields"])
            assert len(bound) == 6
            for off, va, n in bound:
                tables += 1
                entries += n
                print("TABLE", hex(start), off, hex(va), n)
        distinct.add(key)
        print("DW1", i, hex(start), hex(end), "FDE", hex(fdes[key]), "record", index, source,
              "raw", own["raw_equal_bytes"], "of", len(body))
        ledger.append((name, index, source, i, own["id"], hex(start), hex(end), hex(fdes[key]),
                       digest(body), digest(target)))
    controls(path, raw, doc, min(matched))
assert (len(ledger), len(distinct), tables, entries) == (45, 42, 18, 399)
data = "".join("\t".join(map(str, row)) + "\n" for row in ledger).encode()
print("reports", len(ledger), "FDEs", len(distinct), "tables", tables, "entries", entries)
print("ledger SHA-256", digest(data))
assert digest(data) == "9c2a5d3bd21fa5adf5a10ff8e341d7d1460e49c81d2afb294918f4cac33ffc78"
if len(sys.argv) == 2:
    Path(sys.argv[1]).write_bytes(data)
