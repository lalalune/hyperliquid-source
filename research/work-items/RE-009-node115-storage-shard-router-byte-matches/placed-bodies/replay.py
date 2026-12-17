"""Compare the original six #115 router bodies to the registered Wave 4 placements."""
from copy import deepcopy
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT / "tests"))
import verify_router as original
from test_storage_shard_router_115 import StorageShardRouterTest, load_registry

if not __debug__:
    raise RuntimeError("enable assertions")
image = original.load_image()
original.check_target(image)
print("Linux x86-64 #115", original.SHA256)
test = StorageShardRouterTest()
test.test_registered_windows_use_packet_evidence()
registry = load_registry(ROOT)
wave = HERE.parents[1] / "RE-009-i3910-storage-relocations-wave4"
records = json.loads((wave / "comparison.json").read_bytes())
blob = (wave / "placed.bin").read_bytes()
windows = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}
total = before = after = rejected = placed = unresolved = 0
for va in original.ROUTERS:
    w = windows[va]
    row = test.bound_record(w, wave / "comparison.json", records)
    lo = row["source_offset"]
    body = blob[lo:lo + original.SIZE]
    target = original.at(image, va, original.SIZE)
    assert image.exact_fde(va)[1] == w["end"] and original.sha(target) == w["target_body_sha256"]
    check = original.compare(body, target, row["relocations"])
    assert check["relocation_qualified"] and check["raw_equal_bytes"] == row["raw_equal_bytes_after"]
    before += row["raw_equal_bytes_before"]
    after += check["raw_equal_bytes"]
    total += len(body)
    placed += len(row["placed"])
    unresolved += len(row["relocations"])
    for field in row["placed"]:
        changed = bytearray(body)
        changed[field["offset"]] ^= 1
        assert not original.compare(bytes(changed), target, row["relocations"])["relocation_qualified"]
        rejected += 1
    shifted = deepcopy(w)
    shifted["relocations"]["pointer"][1] += 1
    try:
        test.bound_record(shifted, wave / "comparison.json", records)
    except AssertionError:
        pass
    else:
        raise AssertionError("accepted a neighbouring record")
    print(hex(va), original.sha(body), "raw", row["raw_equal_bytes_before"], "->", check["raw_equal_bytes"])
print("bytes", total, "raw", before, "->", after, "placed", placed, "remaining", unresolved)
print("rejected", rejected, "operand mutations and", len(original.ROUTERS), "shifted pointers")
