"""RE-005 #3912. Native envelope parent and dispatch metadata controls."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3912-envelope-neighbors/payload"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class EnvelopePayload(unittest.TestCase):
    def test_offline_envelope_packet(self):
        packet = json.loads((HERE / "records.json").read_bytes())
        self.assertEqual(packet["target_sha256"], SHA)
        for name, digest in packet["inputs"].items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(packet["baseline"]["length"], 814)
        self.assertFalse(packet["baseline"]["matched"])
        row, = packet["records"]
        self.assertEqual((row["start"], row["end"]), (0x36c5720, 0x36c5a73))
        metrics = row["comparison"]
        self.assertEqual([metrics[k] for k in ("bytes", "raw_equal_bytes", "non_relocation_bytes",
                                                "equal_non_relocation_bytes")], [851, 790, 787, 787])
        self.assertEqual(metrics["non_relocation_difference_offsets"], [])
        self.assertEqual(len(row["relocations"]), 16)
        self.assertEqual(len(row["calls"]), 15)
        self.assertEqual(row["native_unwind"]["lsda"], 0x2bafc0)
        self.assertEqual([r["call"] for r in row["callers"]], [0x38d9215, 0x3d37ea3])
        table = row["dispatch"]
        self.assertEqual(table["fallback_count"], 90)
        self.assertEqual(len(row["table_addends"]), 92)
        self.assertEqual([table["entry_offsets"][i] for i in (14, 17, 20, 52)], [0x22c, 0x2ee, 0x42, 0x21d])

    def test_native_and_negative_controls(self):
        subprocess.run([sys.executable, "-B", "-O", "-c", r'''
from copy import deepcopy
from native import *


def flip(buf, pos):
    return buf[:pos] + bytes([buf[pos] ^ 1]) + buf[pos+1:]


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise RuntimeError("corruption was accepted")


img = model.load_image(ROOT/"artifacts/node/115/hl-node", SHA)
indexed = frame(img)
packet = json.loads((HERE / "records.json").read_bytes())
require(original(img) == packet["baseline"], "prior comparison")
raw = bytes.fromhex(ARCHIVE.read_text())
old = json.loads(REPORT.read_bytes())
record, = packet["records"]
check = lambda data: verify(img, indexed, data)
require(check(raw) == record, "complete record")
target = body(img, START)
native = read(img, TABLE, 368)
# A single changed slot in either the genuine compiler table RELA or the native table fails.
for i in range(92):
    reject(lambda: table(target, flip(native, 4*i), record, old))
    reject(lambda: check(flip(raw, record["table_rela_offset"] + i*24 + 16)))
# Lower bound, fallback selector, zero prefix, compact config, propagated error and cleanup.
for i in (0x1b, 0x20, 0x66, 0x9e, 0x1a8, 0x30e):
    reject(lambda: check(flip(raw, record["source_offset"] + i)))
for i, ref in enumerate(record["relocations"]):
    off = ref["offset"]
    reject(lambda: check(flip(raw, record["source_offset"] + off)))
    reject(lambda: check(flip(raw, record["rela_offset"] + i*24 + 16)))
    if i:
        reject(lambda: calls(img, flip(target, off), record["relocations"][1:]))
    else:
        reject(lambda: table(flip(target, off), native, record, old))
for a, offset in CALLERS:
    reject(lambda: caller(flip(body(img, a), offset+1), a, offset))
bad = deepcopy(record)
bad["unwind"]["fde"] = flip(bytes.fromhex(bad["unwind"]["fde"]), 28).hex()
reject(lambda: unwind(img, indexed, bad))
reject(lambda: unwind(img, dict(indexed, end=END+1), record))
reject(lambda: unwind(img, dict(indexed, lsda=LSDA+1), record))
for i in (7, 13, 18):
    reject(lambda: check(flip(raw, record["lsda_offset"] + i)))
print("Replayed both callers and all 15 calls. Rejected all 92 table and 92 RELA mutations,",
      "code, label, CFI and LSDA changes.")
'''], cwd=HERE, check=True)
