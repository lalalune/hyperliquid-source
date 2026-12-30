"""Add this packet's window as one registry shard."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, load_registry  # noqa: E402

INDEX = "research/byte-windows.json"
SHARD = "research/byte-windows/exchange-leader-open-vaults.json"
PACKET = "research/work-items/" + HERE.name


def rows():
    out = []
    for n, rec in enumerate(json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]):
        out.append(dict(
            id="node115-i3919-leader-open-vaults-%x" % rec["start"], target="node115", component="exchange",
            label="Open vaults a user leads (name and address), collected from the small/large vault map (%#x)" % rec["start"],
            start=rec["start"], end=rec["end"], target_body_sha256=rec["target_body_sha256"],
            source_kind="first-party clean-room rebuild", evidence=PACKET + "/records.json",
            source=dict(path=PACKET + "/body.bin", encoding="binary", offset=rec["source_offset"],
                        length=rec["end"] - rec["start"], body_sha256=rec["source_body_sha256"]),
            relocations=dict(path=PACKET + "/records.json", pointer=["records", n, "relocations"]),
            boundary_basis="Complete node #115 .eh_frame FDE called from both approve-agent copies; Rust 1.95.0 ThinLTO "
                           "build with all 16 relocation destinations and 8 LSDA rows checked"))
    return out


def main():
    """The fp-exchange shard is at the size cap, so the packet has its own shard, as other exchange packets do."""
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
    for name in ("body.bin", "records.json"):
        doc["evidence_sha256"][PACKET + "/" + name] = digest((HERE / name).read_bytes())
    index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
