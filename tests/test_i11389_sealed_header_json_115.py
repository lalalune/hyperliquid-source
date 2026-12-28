"""Replay and controls for RE-002-i11389-sealed-header-json-p08 (sealed header JSON writer 0x2336090)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-sealed-header-json-p08"
sys.path.insert(0, str(ROOT / "tools"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SealedHeaderJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = load("sealed_header_json_115", PACKET / "census.py")
        cls.rd = staticmethod(cls.p.node())
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.body = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-sealed-header-json-p08/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/src/both.rs', 'harness/src/cases.rs', 'harness/src/decode.rs', 'harness/src/encode.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/tail.rs', 'offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_replay(self):
        res = self.p.verify(self.rd, self.doc, self.body)
        self.assertEqual((res["bytes"], res["raw_equal_bytes"], res["fields"]), (470, 414, 15))
        self.assertEqual(sorted(res["calls"]), sorted(self.p.CALLS))
        self.assertEqual([x["bytes"] for x in res["literals"]], [4, 6, 24])

    def test_flipped_byte_fails(self):
        r = self.doc["records"][0]
        masked = set(f["offset"] + i for f in r["relocations"] for i in range(4))
        at = next(i for i in range(40, 470) if i not in masked)
        body = bytearray(self.body)
        body[at] ^= 1
        with self.assertRaises(ValueError):
            self.p.verify(self.rd, self.doc, bytes(body))

    def test_registered_row_equals_the_packet(self):
        import byte_progress
        rows = [w for w in byte_progress.load_registry(ROOT)["windows"] if w["id"] == self.p.WID]
        self.assertEqual(len(rows), 1)
        row, = packet_rows(ROOT, rows, PACKET.name)
        self.assertEqual(row, self.p.window(self.doc))

    def test_caller_is_registered_window(self):
        import byte_progress
        reg = [w for w in byte_progress.load_registry(ROOT)["windows"] if w.get("target") == "node115"]
        site = 0x22EB310
        ins = self.rd(site, 5)
        self.assertEqual(ins[0], 0xE8)
        self.assertEqual(site + 5 + int.from_bytes(ins[1:5], "little", signed=True), 0x2336090)
        host = [w for w in reg if w["start"] <= site < w["end"]]
        self.assertEqual([w["id"] for w in host], ["node115-evm-reth115-json-22eb100"])


if __name__ == "__main__":
    unittest.main()
