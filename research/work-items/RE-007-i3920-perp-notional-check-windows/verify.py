"""Register the upper perp notional check of node #115 at 0x5b00f70 and its twin 0x276d0f0 (issue 3920).

verify.py             check both extents against the linked body of RE-004-i3908-b-notional, write census.json
verify.py --register  write the packet shard and pin the evidence digests

The compiled body (body.bin) and its source are those of RE-004-i3908-b-notional; this file only compares it with the
two #115 extents and records the four relocation fields. Each field is checked on #115: the GOT slot holds the same
callee in both extents and every literal field points at bytes equal to the probe constants.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-004-i3908-b-notional"
spec = importlib.util.spec_from_file_location("alt_state_census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
STARTS = (0x276d0f0, 0x5b00f70)
GOT_FIELD = 0x78
SHARD = "research/byte-windows/assets-perp-notional-check.json"
PREFIX = "node115-i3920-perp-notional-check-"
COMPONENT = "assets"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check():
    t = census.Target()
    rec = json.loads((SOURCE / "records.json").read_text(encoding="utf-8"))
    body = (SOURCE / "body.bin").read_bytes()
    assert sha(body) == rec["body"]["source_sha256"]
    literals = rec["target_refs"]["literals"]
    relocations = [{"offset": GOT_FIELD, "type": 9, "addend": -4}] + [{"offset": x["offset"], "type": 2, "addend": -4} for x in literals]
    windows, log = [], []
    for start in STARTS:
        end = t.fde.get(start)
        assert end == start + len(body), hex(start)
        target = t.read(start, len(body))
        r = census.byte_progress.compare(body, target, relocations)
        assert r["relocation_qualified"], hex(start)
        slot = start + GOT_FIELD + 4 + struct.unpack("<i", target[GOT_FIELD:GOT_FIELD + 4])[0]
        callee = t.rel.get(slot)
        assert slot == rec["target_refs"]["got"] and callee == rec["target_refs"]["helper"], hex(start)
        for x in literals:
            at = start + x["offset"] + 4 + struct.unpack("<i", target[x["offset"]:x["offset"] + 4])[0]
            want = bytes.fromhex(x["value"])
            assert at == x["address"] and t.read(at, len(want)) == want, (hex(start), x["offset"])
        masked = {f["offset"] + i for f in relocations for i in range(4)}
        i = next(i for i in range(len(body)) if i not in masked)
        flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
        assert not census.byte_progress.compare(flipped, target, relocations)["relocation_qualified"]
        windows.append({"start": start, "end": end, "component": COMPONENT, "body_sha256": sha(body),
                        "target_body_sha256": sha(target), "raw_equal_bytes": r["raw_equal_bytes"],
                        "got_slot": slot, "callee": callee, "relocations": relocations})
        log.append(f"{start:#x} {end - start} raw-equal {r['raw_equal_bytes']} got {slot:#x} -> {callee:#x} literals equal {len(literals)}")
    doc = {"target_sha256": census.SHA, "source": "research/work-items/RE-004-i3908-b-notional/body.bin",
           "windows_total": len(windows), "bytes_total": sum(w["end"] - w["start"] for w in windows),
           "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "windows": windows}
    return doc, log


def register(doc):
    rel, index_path = HERE.relative_to(ROOT).as_posix(), ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    rows = []
    for i, w in enumerate(doc["windows"]):
        rows.append({"id": f"{PREFIX}{w['start']:x}",
                     "label": f"Upper perp notional check: product limits and cap lookup through 0x3d19870 ({w['start']:#x})",
                     "component": w["component"], "target": "node115", "start": w["start"], "end": w["end"],
                     "target_body_sha256": w["target_body_sha256"],
                     "source": {"path": doc["source"], "encoding": "binary", "offset": 0,
                                "length": w["end"] - w["start"], "body_sha256": w["body_sha256"]},
                     "source_kind": "first-party clean-room rebuild",
                     "boundary_basis": "Complete #115 .eh_frame FDE and linked probe STT_FUNC of equal length",
                     "evidence": rel + "/census.json",
                     "relocations": {"path": rel + "/census.json", "pointer": ["windows", i, "relocations"]}})
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n", encoding="utf-8")
    if SHARD not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [SHARD])
    index["evidence_sha256"][rel + "/census.json"] = sha((HERE / "census.json").read_bytes())
    index["evidence_sha256"][doc["source"]] = sha((ROOT / doc["source"]).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(rows), "in", SHARD)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--register", action="store_true")
    a = p.parse_args()
    doc, log = check()
    stored = HERE / "census.json"
    text = json.dumps(doc, separators=(",", ":")) + "\n"
    if a.register:
        stored.write_text(text, encoding="utf-8")
        register(doc)
    assert stored.read_text(encoding="utf-8") == text, "census.json differs from a fresh check"
    print("\n".join(log))
    print(doc["windows_total"], "windows", doc["bytes_total"], "bytes", doc["raw_equal_bytes"], "raw-equal")
