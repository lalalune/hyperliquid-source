"""RE-008 #115. Check current linked helpers and the original object records."""
from functools import cache
import json

from replay_limbs import ROOT, check, compare, sha
from replay_limbs import load_registry as load_objects
from replay_limbs import registered_body as object_body

# These eight entries no longer use RELA masks in the current registry.
LINKED = {0x141e251, 0x141e264, 0x6355830, 0x6355900, 0x635de30,
          0x1680c10, 0x1681da0, 0x5963a10}


def load_registry(addresses):
    selected = LINKED & addresses
    objects = load_objects(addresses - selected)
    if selected:
        doc = json.loads((ROOT/"research/byte-windows.json").read_bytes())
        for row in doc["windows"]:
            va = row["start"]
            if va not in selected:
                continue
            src = row["source"]
            check(va not in objects and row["target"] == "node115"
                  and row["relocations"] is None and src["encoding"] == "binary"
                  and src["body_sha256"] == row["target_body_sha256"]
                  and src["length"] == row["end"]-va, ("linked row", hex(va)))
            check(sha((ROOT/src["path"]).read_bytes()) == doc["evidence_sha256"][src["path"]],
                  ("linked file", hex(va)))
            objects[va] = row
    check(objects.keys() == addresses, "registered addresses")
    return objects


def registered_body(registry, target, va):
    if va not in LINKED:
        return object_body(registry, target, va)
    row = registry[va]
    src = row["source"]
    pos = src["offset"]
    code = (ROOT/src["path"]).read_bytes()[pos:pos+src["length"]]
    check(row["end"] == target.ends[va] and sha(code) == src["body_sha256"]
          and code == target.body(va), ("full linked body", hex(va)))
    return code


# The attachment report includes original source hashes. Verify those bodies
# independently, alongside the live linked versions at the same addresses.
ARCHIVES = {
    "format": ("RE-008-node115-consensus-referenced-helpers", "format.json", "format.bin",
               "5eff1649dde961ac618211ed60fc16ac6dae4c88992382897ade06da08966aed"),
    "std": ("RE-002-node115-std-census", "census.json", "bodies.bin",
            "08f67f5d5e55e50093f766f87a4ff858e8e9e589841c0fb3ed06578a7feccc5c"),
    "native": ("RE-002-node115-native-libs-wave3-tls-census", "census.json", "bodies.bin",
               "90a128066e20f5db014047d393de61b8cd505692abcdbdc83f79ed0717c471d5"),
}


@cache
def archive(name):
    packet, file, blob, digest = ARCHIVES[name]
    root = ROOT/"research/work-items"/packet
    raw = (root/file).read_bytes()
    check(sha(raw) == digest, name)
    return json.loads(raw)["records"], (root/blob).read_bytes()


def attachment_input(registry, target, va):
    code = registered_body(registry, target, va)
    key = registry[va]["id"]
    if va in LINKED:
        source = "format" if va == 0x141e251 else "std" if va == 0x141e264 else "native"
        rows, binary = archive(source)
        row, = [r for r in rows if r["start"] == va]
        offset = row["source_offset"]
        old = binary[offset:offset+len(code)]
        check(sha(old) == row["source_body_sha256"] and row["end"] == target.ends[va]
              and sha(code) == row["target_body_sha256"]
              and compare(old, code, row["relocations"])["relocation_qualified"],
              ("previous helper", hex(va)))
        code = old
        if va == 0x141e251:
            check(key == "node115-reserve-failure-141e251", "replacement identity")
            key = "node115-re008-referenced-141e251"
    return dict(id=key, source_sha256=sha(code), target_sha256=sha(target.body(va)))
