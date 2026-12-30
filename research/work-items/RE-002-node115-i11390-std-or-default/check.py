"""RE-002 #11390: node #115 0x29aef60 is std HashMap Entry<Address, DbAccount>::or_default from revm-database 41.0.0.

Static analysis only: the captured binary is read as data and never run. MIT.

Reuses the RE-011-i3922-cache-db-commit-basic build (its build.sh, variant b) and its check.py comparison
(whole FDE and LSDA, relocation fields resolved against the node graph, code and data corruption controls).

  check.py B1 B2              compare two builds of that packet (variant b) with #115, check records.json and bodies.bin
  check.py B1 B2 --write      write records.json and bodies.bin
  check.py B1 B2 --register   also point the existing window node115-i3929-hse2-29aef60 at this evidence
"""
import argparse
import collections
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-011-i3922-cache-db-commit-basic"
spec = importlib.util.spec_from_file_location("cache_db_check", BASE / "check.py")
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

WANT = {
    0x22F3160: ("node115-i3929-hse2-22f3160",
                ("4Once15call_once_force", "8OnceLock", "8Bytecode", "11default_ref"),
                "std (rustc 1.95.0) Once::call_once_force closure of OnceLock<revm_bytecode::Bytecode>::initialize, "
                "from Bytecode::default_ref as used by revm-database 41.0.0 (0x22f3160)"),
    0x29AEF60: ("node115-i3929-hse2-29aef60",
                ("3std", "11collections", "4hash", "3map", "5Entry", "7address7Address", "9DbAccount", "10or_default"),
                "std (rustc 1.95.0) HashMap Entry<alloy_primitives::Address, revm_database::DbAccount>::or_default, "
                "instantiated by revm-database 41.0.0 CacheDB::commit (0x29aef60)"),
}
C.WANT.clear()
C.WANT.update({a: ("b", parts, label) for a, (_, parts, label) in WANT.items()})
BIN, DOC = HERE / "bodies.bin", HERE / "records.json"
SHARDS = "research/byte-windows"


def register(rows):
    """Point the existing same-extent windows at this evidence; their ids and extents stay."""
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    main_path = Path("research/byte-windows.json")
    reg = json.loads(main_path.read_text(encoding="utf-8"))
    every = [(main_path, w) for w in reg["windows"]]
    for shard in reg["shards"]:
        every += [(Path(shard), w) for w in json.loads(Path(shard).read_text(encoding="utf-8")).get("windows", [])]
    for i, row in enumerate(rows):
        wid, _, label = WANT[row["start"]]
        hits = [(path, w) for path, w in every
                if w.get("target") == "node115" and w["start"] < row["end"] and row["start"] < w["end"]]
        C.require(len(hits) == 1 and hits[0][1]["id"] == wid and hits[0][0] == main_path,
                  "expected only %s, found %s" % (wid, [(str(h[0]), h[1]["id"]) for h in hits]))
        path, w = hits[0]
        C.require((w["start"], w["end"]) == (row["start"], row["end"]), "extent")
        for k in ("raw_equal", "relocation_qualified", "source_build", "harness"):
            w.pop(k, None)
        w.update(label=label, dependency="rust-std", target_body_sha256=row["target_body_sha256"],
                 source=dict(path=source, encoding="binary", offset=row["source_offset"], length=row["bytes"],
                             body_sha256=row["source_body_sha256"]),
                 source_kind="Published revm-database 41.0.0 code (RE-011-i3922-cache-db-commit-basic build, variant b), "
                             "unplaced ThinLTO object",
                 boundary_basis="Whole #115 FDE and LSDA rows in RE-011-i3922-cache-db-commit-basic/check.py",
                 evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"]))
    return main_path, reg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("b1", type=Path)
    ap.add_argument("b2", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    a = ap.parse_args()
    C.require(a.b1.resolve() != a.b2.resolve(), "distinct builds")
    image, target, elf = C.readers.Image(), C.unwind.load_target(), C.macro.Target()
    got = [C.compare(b, "b", image, target, elf) for b in (a.b1, a.b2)]
    C.require(got[0] == got[1], "build drift")
    blob, rows = b"", []
    for row, body in sorted(got[0], key=lambda r: r[0]["start"]):
        row["source_offset"] = len(blob)
        blob += body
        rows.append(row)
    data = (json.dumps(dict(target_sha256=C.readers.SHA, records=rows), indent=1, sort_keys=True) + "\n").encode()
    if a.write or a.register:
        DOC.write_bytes(data)
        BIN.write_bytes(blob)
    C.require(DOC.read_bytes() == data and BIN.read_bytes() == blob, "packet drift")
    print("RE-002 #11390 node #115", C.readers.SHA)
    for row in rows:
        c = collections.Counter(r["result"] for r in row["relocations"])
        print(hex(row["start"]), hex(row["end"]), row["bytes"], "raw equal", row["raw_equal_bytes"],
              "outside fields", row["equal_non_relocation_bytes"], "fields", len(row["relocations"]),
              dict(sorted(c.items())), "LSDA rows", len(row["sites"] or []), "data objects", row["checked_data_objects"])
        print(" ", row["symbol"])
        for t, r in sorted({(r["target"] or 0, r["symbol"]) for r in row["relocations"] if r["result"] == "differs"}):
            print("  differs", hex(t), r)
    print("two builds equal; code, data, frame and omitted-field controls rejected")
    if a.register:
        path, reg = register(rows)
        reg["evidence_sha256"].update({str(q.relative_to(Path.cwd())): C.digest(q.read_bytes()) for q in (BIN, DOC)})
        path.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
        print("registered", len(rows), "windows in", path)


if __name__ == "__main__":
    main()
