"""Refresh the pre-existing map_56 window with validated L1Map evidence; never duplicate it."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WID = "node115-dcopy-3c6f090"
START, END = 0x3c6f090, 0x3c6f16b


def sha(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()


def main():
    records = json.loads((HERE / "records.json").read_text())
    if not (records["function"]["object_comparison"]["relocation_qualified"]):
        raise AssertionError()
    basis = ("Complete #115 .eh_frame FDE 0x3c6f090..0x3c6f16b; one actual ELF PLT32 relocation "
             "to collect_seq; all 215 non-relocation bytes equal; target call destination 0x4193a90. "
             "The compiled L1Map Rows/Either shape establishes the 56-byte-entry container, not key/value semantics")
    window = dict(id=WID,
                  label="Bridge2 L1Map 56-byte-entry collect_seq serializer (0x3c6f090); key/value semantics not established",
                  component="bridge", target="node115", start=START, end=END,
                  target_body_sha256=records["function"]["target_body_sha256"],
                  source=dict(path=REL + "/bodies.bin", encoding="binary", offset=0,
                              length=END - START, body_sha256=sha("bodies.bin")),
                  source_kind="Rust 1.95.0 first-party L1Map rebuild, unlinked compiler body; relocation-qualified only",
                  boundary_basis=basis, evidence=REL + "/records.json",
                  relocations=dict(path=REL + "/records.json", pointer=["function", "relocations"]))
    shard_path = ROOT / "research/byte-windows/exact-copies-differing-callees.json"
    shard = json.loads(shard_path.read_text())
    old = [w for w in shard["windows"] if w["id"] == WID]
    if not (len(old) == 1 and (old[0]["start"], old[0]["end"]) == (START, END)):
        raise AssertionError()
    if not (old[0]["source"]["body_sha256"] == sha("bodies.bin")):
        raise AssertionError("lineage/body changed")
    shard["windows"] = [window if w["id"] == WID else w for w in shard["windows"]]
    shard_path.write_text(json.dumps(shard, separators=(",", ":")) + "\n")
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text())
    for name in ("records.json", "bodies.bin"):
        index["evidence_sha256"][REL + "/" + name] = sha(name)
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
