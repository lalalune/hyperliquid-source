"""RE-005 #3912. Verify unlinked action envelope neighbors on node #115."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3912-envelope-neighbors"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class EnvelopeNeighbors(unittest.TestCase):
    def test_prefix_packet(self):
        report = json.loads((HERE / "records.json").read_bytes())
        self.assertEqual(report["target_sha256"], SHA)
        for name, digest in report["inputs"].items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)
        row, = report["records"]
        self.assertEqual((row["start"], row["end"]), (0x36ac200, 0x36ac41c))
        metrics = row["comparison"]
        self.assertEqual([metrics[k] for k in ("bytes", "raw_equal_bytes", "non_relocation_bytes",
                                               "equal_non_relocation_bytes")], [540, 521, 520, 520])
        self.assertEqual(metrics["non_relocation_difference_offsets"], [])
        self.assertEqual([r["offset"] for r in row["relocations"]], [65, 340, 365, 382, 428])
        self.assertEqual([c["destination"] for c in row["calls"]],
                         [0x38f6320, 0x5cda910, "memcpy", 0x5cdad40, 0x1536a90])
        self.assertEqual(row["callers"][0]["call"], 0x2af8be0 + 0x4e7)
        self.assertEqual(row["native_unwind"]["fde"], 0xe01658)
        self.assertEqual(len(row["unwind"]["references"]), 1)

    def test_replay_and_rejections(self):
        # Keep local imports isolated. -O checks that validation never depends on assert.
        subprocess.run([sys.executable, "-B", "-O", "-c", r'''
from copy import deepcopy
from extract import Object
from tempfile import TemporaryDirectory
from verify import *


def flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset+1:]


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise RuntimeError("accepted corrupted evidence")


img = model.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
indexed, imports = frames(img), model.glob_dat_names(img)
report = json.loads((HERE / "records.json").read_bytes())
for row in report["records"]:
    unit = row["unit"]
    raw = bytes.fromhex(path_for(unit).read_text())
    def check(data):
        return verify(img, indexed, imports, unit, data)
    require(check(raw) == row, "artifact replay")
    start = row["start"]
    target = body(img, start)
    refs = row["relocations"]
    if unit == "prefix":
        # alter lower bound, endian conversion, last-byte read and return tag
        for i in (0x14, 0x59, 0xb2, 0x1d):
            reject(lambda: check(flip(raw, row["source_offset"] + i)))
    for i, ref in enumerate(refs):
        off = ref["offset"]
        reject(lambda: check(flip(raw, row["source_offset"] + off)))
        reject(lambda: check(flip(raw, row["rela_offset"] + i * 24 + 16)))
        reject(lambda: calls(img, unit, refs, flip(target, off), imports))
    reject(lambda: calls(img, unit, refs[:-1], target, imports))
    reject(lambda: calls(img, unit, refs, target, imports | {0x64df508: "wrong"}))
    for a, off, slot in CALLERS[unit]:
        reject(lambda: caller(img, unit, flip(body(img, a), off + 2), a, off, slot))
    frame = indexed[start]
    reject(lambda: unwind(img, dict(frame, end=frame["end"]-1), row))
    reject(lambda: unwind(img, dict(frame, lsda=1), row))
    bad = deepcopy(row)
    bad["unwind"]["fde"] = flip(bytes.fromhex(bad["unwind"]["fde"]), 20).hex()
    reject(lambda: unwind(img, frame, bad))
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/"rust.o"
        path.write_bytes(raw)
        obj = Object(path)
        section = obj.secs[obj.names[".eh_frame"]]
        reject(lambda: check(flip(raw, section["offset"] + row["unwind"]["fde_offset"] + 12)))
print("Offline digest, FDE, CFI, fixed bytes, ELF RELAs and inbound and outbound call controls passed")
'''], cwd=HERE, check=True)
