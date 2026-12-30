"""Add this packet's window as one registry shard."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, load_registry  # noqa: E402

INDEX = "research/byte-windows.json"
SHARD = "research/byte-windows/dep-rust-alloc-book-trigger-collect.json"
PACKET = "research/work-items/" + HERE.name
CREDITED_ELSEWHERE = {0x5B7ECE0: "node115-l1map-wrap-collect-5b7ece0", 0x5B931C0: "node115-l1map-wrap-collect-5b931c0"}


def rows():
    out = []
    for n, rec in enumerate(json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]):
        if rec["start"] in CREDITED_ELSEWHERE:
            continue
        out.append(dict(
            id=rec["id"], target="node115", component=rec["component"], dependency=rec["dependency"], label=rec["label"],
            start=rec["start"], end=rec["end"], target_body_sha256=rec["target_body_sha256"],
            source_kind=rec["source_kind"], evidence=PACKET + "/records.json",
            source=dict(path=PACKET + "/rebuilt.hex", encoding="hex", offset=rec["source_offset"],
                        length=rec["source_length"], body_sha256=rec["source_body_sha256"]),
            relocations=dict(path=PACKET + "/records.json", pointer=["records", n, "relocations"]),
            boundary_basis="Complete node #115 .eh_frame FDE and complete compiled rustc 1.95.0 function (v0 symbol); "
                           "every relocation field bound to one node address; node callers checked"))
    return out


def main():
    """Write this packet's own shard and pin its evidence digests in the index."""
    index = ROOT / INDEX
    registry = load_registry(ROOT, INDEX)
    ids = {w["id"] for w in rows()}
    for other in registry["windows"]:
        if other["target"] == "node115" and other["id"] not in ids:
            for row in rows():
                if other["start"] < row["end"] and row["start"] < other["end"]:
                    raise ValueError("overlap with " + other["id"])
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=rows()), separators=(",", ":")) + "\n", encoding="utf-8")
    doc = json.loads(index.read_text(encoding="utf-8"))
    if SHARD not in doc["shards"]:
        doc["shards"].append(SHARD)
    for name in ("rebuilt.hex", "records.json"):
        doc["evidence_sha256"][PACKET + "/" + name] = digest((HERE / name).read_bytes())
    index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
