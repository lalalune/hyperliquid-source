"""Vendored-crates part 1 packets (node 115, issue 3929): verification and corruption controls."""
import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
MATCHER = ITEMS / "RE-002-i3929-p01-clap-parser-help/match.py"


class P01Packets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("p01_match_test", MATCHER)
        cls.match = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.match)
        cls.target = cls.match.Target()
        cls.packets = [p.parent for p in sorted(ITEMS.glob("RE-002-i3929-p01-*/packet.json"))]
        registry = [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]
        cls.windows = {w["id"]: w for p in registry for w in json.loads(p.read_text()).get("windows", [])}

    def test_packets_verify_and_are_registered(self):
        self.assertTrue(self.packets)
        for packet in self.packets:
            with self.subTest(packet.name):
                spec = importlib.util.spec_from_file_location("p01_" + packet.name.replace("-", "_"), packet / "match.py")
                own = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(own)
                doc = own.verify(packet, self.target)
                for r in doc["records"]:
                    w = self.windows[r["id"]]
                    self.assertEqual((w["start"], w["end"], w.get("dependency")), (r["start"], r["end"], r["dependency"]))
                    if not w["source"]["path"].startswith(packet.relative_to(ROOT).as_posix() + "/"):
                        continue  # superseded: another packet now supplies this window's source body
                    self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])

    def test_changed_body_byte_is_rejected(self):
        for packet in self.packets:
            doc = json.loads((packet / "census.json").read_text())
            bodies = (packet / "bodies.bin").read_bytes()
            for r in doc["records"]:
                masked = {r2["offset"] + i for r2 in r["relocations"] for i in range(-4, 12)}
                free = [i for i in range(r["bytes"]) if i not in masked]
                if not free:  # bodies shorter than the margin: bytes outside the 4-byte fields themselves
                    exact = {r2["offset"] + i for r2 in r["relocations"] for i in range(4)}
                    free = [i for i in range(r["bytes"]) if i not in exact]
                for at in (free[0], free[len(free) // 2], free[-1]):
                    body = bytearray(bodies[r["source_offset"]:][:r["bytes"]])
                    body[at] ^= 1
                    got = self.match.compare(bytes(body), self.target.read(r["start"], r["bytes"]), r["relocations"])
                    self.assertFalse(got["relocation_qualified"], (packet.name, r["id"], at))

    def test_shifted_start_is_rejected(self):
        for packet in self.packets:
            doc = json.loads((packet / "census.json").read_text())
            bodies = (packet / "bodies.bin").read_bytes()
            for r in doc["records"]:
                body = bodies[r["source_offset"]:][:r["bytes"]]
                try:
                    got = self.match.compare(body, self.target.read(r["start"] + 1, r["bytes"]),
                                             copy.deepcopy(r["relocations"]))
                except ValueError:
                    continue
                self.assertFalse(got["relocation_qualified"], r["id"])


if __name__ == "__main__":
    unittest.main()
