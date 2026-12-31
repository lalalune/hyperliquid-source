"""Bind three previously captured object excerpts to their #115 census rows.

The input reports retain the original field names, references and observations.
The resulting census supplies the explicit source offset and body digest needed
by tools/byte_progress.py. No new mask or normalization is applied.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, loads_evidence, sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INPUTS = [
    ("block-wire-clones-115", "elements.json", 2, "element-bodies.bin", 0x22B38A0, 528, 620),
    ("storage-adapter-115", "records.json", 0, "bodies.bin", 0x433BCF0, 0, 2265),
    ("chain-spec-init-115", "records.json", 0, "bodies.bin", 0x4345010, 0, 1123),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def generate():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    text = next(s for s in sections(image) if s["name"] == ".text")
    records = []
    for packet, report, index, source, va, offset, size in INPUTS:
        directory = HERE.parent / ("RE-011-i3918-" + packet)
        raw = (directory / report).read_bytes()
        record = loads_evidence(raw)["records"][index]
        assert (record["start"], record["end"]) == (va, va + size)
        assert text["address"] <= va < va + size <= text["address"] + text["size"]
        start = va - text["address"] + text["offset"]
        target = image[start:start + size]
        binary = (directory / source).read_bytes()
        if "source_offset" in record:
            assert offset == record["source_offset"]
        else:
            assert offset == index == 0 and len(binary) == size
        body = binary[offset:offset + size]
        assert len(body) == len(target) == size
        assert sha(target) == record.get("target_body_sha256", record.get("target_sha"))
        digests = [record[k] for k in ("source_body_sha256", "source_sha", "body_sha256") if k in record]
        assert digests == [sha(body)]
        fields = record["relocations"]
        result = compare(body, target, fields)
        assert result["relocation_qualified"]
        changed = bytearray(body)
        changed[0] ^= 1
        assert not compare(bytes(changed), target, fields)["relocation_qualified"]
        records.append({
            "start": va, "end": va + size,
            "report": (directory / report).relative_to(ROOT).as_posix(),
            "report_sha256": sha(raw), "record_index": index,
            "source_path": (directory / source).relative_to(ROOT).as_posix(),
            "source_offset": offset, "source_body_sha256": sha(body),
            "target_body_sha256": sha(target), "relocations": fields,
        })
        print(f"{va:#x} {size} bytes, {result['raw_equal_bytes']} raw equal, "
              f"{result['non_relocation_bytes']} equal outside relocations, changed first byte rejected")
    return (json.dumps({"target_sha256": SHA, "records": records}, indent=2, sort_keys=True) + "\n").encode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = generate()
    path = HERE / "relocations.json"
    if args.write:
        path.write_bytes(data)
    assert path.read_bytes() == data
