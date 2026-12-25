"""Join the fixed #3923 inventory against one snapshot of the code-window catalogue."""
import argparse
from collections import Counter
import csv
from hashlib import file_digest
import io
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
INVENTORY = Path("research/work-items/RE-009-node115-abci-mapped-inventory/inventory.tsv")
CATALOGUE = Path("research/catalogue/byte-coverage.json")
PC = {0x2BBB0B0, 0x2BBB250, 0x537EBF0, 0x537E940}


def hash_file(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def windows(path):
    # The catalogue is a compact one-line JSON document. Buffer one chunk and an unfinished row.
    decoder = json.JSONDecoder()
    with path.open(encoding="utf8") as stream:
        prefix = stream.read(1 << 20)
        key = '"windows":['
        if key not in prefix:
            raise ValueError("catalogue schema")
        buffer = prefix.split(key, 1)[1]
        at = 0
        while True:
            try:
                row, end = decoder.raw_decode(buffer, at)
                sep = buffer[end]
            except (IndexError, json.JSONDecodeError):
                more = stream.read(1 << 17)
                if not more:
                    raise ValueError("truncated catalogue")
                buffer = buffer[at:]+more
                at = 0
                continue
            yield row
            if sep == "]":
                break
            if sep != ",":
                raise ValueError("catalogue separator")
            at = end + 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    with INVENTORY.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    by_extent = {(int(r["start_va"], 16), int(r["end_va"], 16)): r for r in rows}
    if len(by_extent) != len(rows) or len(rows) != 2485:
        raise ValueError("baseline inventory differs")
    found, pc = {}, {}
    totals = Counter()
    for w in windows(CATALOGUE):
        if w["target"] != "node115":
            continue
        key = w["start"], w["end"]
        if key in by_extent:
            if key in found:
                raise ValueError("duplicate window")
            found[key] = w["component"]
        if w["component"] == "abci" and not w.get("dependency"):
            totals.update(windows=1, bytes=w["bytes"], raw_equal_bytes=w["raw_equal_bytes"],
                          raw_equal_windows=int(w["raw_equal"]),
                          qualified_windows=int(w["relocation_qualified"]))
        if w["start"] in PC:
            pc[hex(w["start"])] = {k: w[k] for k in ("id", "bytes", "raw_equal_bytes", "relocation_bytes",
                "equal_non_relocation_bytes", "non_relocation_difference_offsets", "relocation_qualified")}
    if len(pc) != 4:
        raise ValueError("missing Pc rows")
    missing = [row for key, row in by_extent.items() if key not in found]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(rows[0]), delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(missing)
    stats = dict(input_sha256={str(p): hash_file(p) for p in [INVENTORY, CATALOGUE]},
                 target_sha256="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
                 selected_first_party_abci=dict(totals), pc_windows=pc, inventory_rows=len(by_extent),
                 covered_by_component=dict(Counter(found.values())), missing=len(missing),
                 missing_bytes=sum(int(r["size"]) for r in missing),
                 missing_closure=sum(int(r["in_closure"]) for r in missing),
                 missing_closure_bytes=sum(int(r["size"]) for r in missing if r["in_closure"] == "1"),
                 missing_bracketed=sum(int(r["in_bracket"]) for r in missing))
    for name, content in [("uncovered.tsv", out.getvalue()), ("inventory.json", json.dumps(stats, indent=2, sort_keys=True)+"\n")]:
        if args.record:
            (HERE / name).write_text(content)
        elif (HERE / name).read_text() != content:
            raise ValueError(f"snapshot mismatch {name}, use the pinned source revision")
    print(f"inventory {len(by_extent)} aligned {len(found)} missing {len(missing)} ({stats['missing_bytes']} bytes)")
    print(f"closure missing {stats['missing_closure']} ({stats['missing_closure_bytes']} bytes)")
    print(f"first-party abci {dict(totals)}")


if __name__ == "__main__":
    main()
