"""Check Wave 1 row order and original bodies using the eleven source censuses."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

packet = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(packet))
import rebuild as r  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

ARCHIVE = "156372113eb247b3cb11110c67f063d3a59b94868e6b5c232d4d8c00293d5354"


def check(condition, name):
    if not condition:
        raise ValueError(name)


def main():
    index = r.vreg.load()
    pins = index["evidence_sha256"]
    rows = r.wave1_windows(index["windows"])
    del index
    blob, sections, _ = r.parse_target(r.REPO_ROOT)
    text = sections[".text"]
    bounds = {(f["start"], f["end"]) for f in eh_frame_records(blob, list(sections.values()))[1]}
    print("node #115", sha256(blob).hexdigest())
    source_files = {}
    documents = {}
    for row in rows:
        source = row["source"]
        for path in (source["path"], row["evidence"]):
            if path not in source_files:
                data = (r.REPO_ROOT / path).read_bytes()
                check(sha256(data).hexdigest() == pins[path], path)
                source_files[path] = data
        if row["evidence"] not in documents:
            documents[row["evidence"]] = json.loads(source_files[row["evidence"]])
        kind, i, field = row["relocations"]["pointer"]
        rec = documents[row["evidence"]][kind][i]
        a, b = row["start"], row["end"]
        check((a, b) in bounds, row["id"])
        start = text["offset"] + a - text["address"]
        original = source_files[source["path"]]
        pos = source["offset"]
        check(row["relocations"]["path"] == row["evidence"] and field == "relocations", row["id"])
        if kind == "windows":  # Debug wave 1 uses hex VAs and body_* keys.
            span = (int(rec["start"], 16), int(rec["end"], 16), rec["body_offset"])
            digest = rec["body_sha256"]
        else:
            span = (rec["start"], rec["end"], rec["source_offset"])
            digest = rec["source_body_sha256"]
        check(span == (a, b, pos), row["id"])
        check(sha256(original[pos:pos+b-a]).hexdigest() == source["body_sha256"] == digest, row["id"])
        check(sha256(blob[start:start+b-a]).hexdigest() == row["target_body_sha256"] ==
              rec["target_body_sha256"], row["id"])
    for path, count in Counter(row["evidence"] for row in rows).items():
        print(path, count, pins[path])
    print(len(rows), "FDEs and original bodies", sum(w["end"] - w["start"] for w in rows), "bytes")
    # The archived comparison authenticates the independent ordering after derivation.
    archive = (packet / "comparison.json").read_bytes()
    check(sha256(archive).hexdigest() == ARCHIVE == pins[r.PACKET_REL + "/comparison.json"], "archive")
    order = [w["id"] for w in rows[:113]]
    check(order == [w["id"] for w in json.loads(archive)["records"]], "placed order")
    print("ordered IDs, LF terminated", len(order), sha256(("".join(v + "\n" for v in order)).encode()).hexdigest())


if __name__ == "__main__":
    main()
