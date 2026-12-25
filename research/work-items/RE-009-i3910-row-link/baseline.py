"""Only after placement, compare against the earlier unplaced or partially linked objects."""
import json
from pathlib import Path

from extract import HERE, require, sha


def compare():
    inputs = json.loads((HERE/"objects.json").read_bytes())
    data = json.loads((HERE/"records.json").read_bytes())
    placed = (HERE/"placed.bin").read_bytes()
    old = {}
    starts = {r["start"] for r in data["records"]}
    for shard in ("fp-storage", "storage-archive-row-drop", "storage-archive-pair-drop"):
        registry = Path("research/byte-windows")/(shard+".json")
        for window in json.loads(registry.read_bytes())["windows"]:
            if window["start"] not in starts:
                continue
            require(window["dependency"] == ("rust-alloc" if window["start"] in (0x231bc30, 0x5b4df60)
                                               else "rust-core"), "dependency changed")
            while window.get("prior_candidate"):
                for key in ("start", "end", "id", "component", "target", "dependency", "target_body_sha256"):
                    require(window[key] == window["prior_candidate"][key], "changed identity")
                window = window["prior_candidate"]
            old[window["start"]] = window
    for row in data["records"]:
        a, size = row["start"], row["size"]
        before = old[a]
        ref = before["source"]
        b = Path(ref["path"]).read_bytes()
        if ref["encoding"] == "hex":
            b = bytes.fromhex(b.decode())
        pos = ref["offset"]
        source = b[pos:pos+size]
        require(sha(source) == ref["body_sha256"] and size == ref["length"], "prior digest")
        p = row["source_offset"]
        result = placed[p:p+size]
        require(before["target"] == "node115" and before["component"] == "storage"
                and before["target_body_sha256"] == sha(result) == row["target_sha256"],
                "prior target")
        ref = before["relocations"]
        items = json.loads(Path(ref["path"]).read_bytes())
        for part in ref["pointer"]:
            items = items[part]
        fields = [(f["offset"], f["type"]) for f in items]
        raw = bytes.fromhex(inputs[row["object_key"]]["body"])
        require(fields == [(f["offset"], f["type"]) for f in row["fields"]], "prior fields")
        clean = bytearray(source)
        for off, _ in fields:
            clean[off:off+4] = bytes(4)
        require(clean == raw, "different non-field bytes")
        print(before["id"], before["dependency"], "previous", sum(x == y for x, y in zip(source, result)),
              "object", row["raw_equal"], "of", size, "outside fields identical",
              size-4*len(fields))
    print("PASS retained sources, ownership, relocation positions and types")


if __name__ == "__main__":
    compare()
