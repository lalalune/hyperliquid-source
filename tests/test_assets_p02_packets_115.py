"""RE-004 (#3908): packets that compare Rust bodies through their own census.py."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKETS = {
    "RE-004-i3908-p02a-small-readers": (11, 2608, 2413),
    "RE-004-i3908-p02b-event-writers": (2, 833, 774),
    "RE-004-i3908-p02c-content-serializers": (2, 1242, 1108),
    "RE-004-i3908-p02e-outcome-side-spec": (1, 432, 378),
    "RE-004-i3908-p02f-proposer-observer": (1, 111, 97),
    "RE-004-i3908-p02g-order-core-pretty": (65, 49395, 45484),
    "RE-004-i3908-p02i-perp-scale": (1, 854, 806),
    "RE-004-i3908-p02k-balance-event": (1, 640, 608),
    "RE-004-i3908-p02l-journal-writer": (1, 917, 821),
    "RE-004-i3908-p02n-history-window": (2, 2308, 2158),
    "RE-004-i3908-p02p-perp-price-candidate": (1, 1054, 910),
    "RE-004-i3908-p02r-array-clone": (1, 616, 581),
}


def load(packet):
    spec = importlib.util.spec_from_file_location("census_" + packet.replace("-", "_"), packet_dir(packet) / "census.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def packet_dir(packet):
    return ROOT / "research/work-items" / packet


class AssetsP02Packets(unittest.TestCase):
    def test_bodies_match_and_controls_fail(self):
        for packet, totals in PACKETS.items():
            with self.subTest(packet=packet):
                census = load(packet)
                self.assertEqual(census.verify(quiet=True), totals)
                doc, bodies = census.load()
                at = next(i for i in range(64) if not any(r["offset"] <= i < r["offset"] + 4 for r in doc["relocations"][0]))
                window = doc["windows"][0]
                bad = bytearray(bodies)
                bad[window["source"]["offset"] + at] ^= 1
                end = window["source"]["offset"] + window["end"] - window["start"]
                changed = json.loads(json.dumps(doc))
                changed["bodies_sha256"] = census.sha(bytes(bad))
                changed["windows"][0]["source"]["body_sha256"] = census.sha(bytes(bad[window["source"]["offset"]:end]))
                with self.assertRaisesRegex(ValueError, "outside relocations"):
                    census.verify(changed, bytes(bad), quiet=True)
                shifted = json.loads(json.dumps(doc))
                shifted["windows"][0]["end"] -= 1
                with self.assertRaisesRegex(ValueError, "bad extent"):
                    census.verify(shifted, bodies, quiet=True)

    def test_manifest(self):
        for packet in PACKETS:
            for line in (packet_dir(packet) / "MANIFEST.sha256").read_text().splitlines():
                digest, name = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((packet_dir(packet) / name).read_bytes()).hexdigest(), digest, name)

    def test_registered_windows_are_the_packet_windows(self):
        # The shard also holds windows of packets without a census.py (p02v records.json): compare only these packets.
        # prior_candidate is registry metadata (archived copies the compiled window replaced), not packet output.
        def pick_packet_row(w):
            cur = w
            while isinstance(cur, dict):
                ev = cur.get("evidence", "")
                parts = ev.split("/")
                if len(parts) > 2 and parts[2] in PACKETS:
                    return {k: v for k, v in cur.items() if k != "prior_candidate"}
                cur = cur.get("prior_candidate")
            return None
        shard = [r for w in json.loads((ROOT / "research/byte-windows/assets-p02.json").read_text())["windows"]
                 if (r := pick_packet_row(w)) is not None]
        expected = [{k: v for k, v in w.items() if k != "prior_candidate"}
                    for packet in PACKETS for w in json.loads((packet_dir(packet) / "windows.json").read_text())["windows"]]
        self.assertEqual(shard, sorted(expected, key=lambda w: w["start"]))


if __name__ == "__main__":
    unittest.main()
