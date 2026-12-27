"""RE-010: the handle_request_rate_limiter lazy-cell initializer at 0x2f19520 (node #115)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-request-rate-limiter-cell"
SHARD = ROOT / "research/byte-windows/exchange-3919-dec24.json"


def load():
    spec = importlib.util.spec_from_file_location("census_re010_rrl", PACKET / "census.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RequestRateLimiterCell(unittest.TestCase):
    def test_body_matches_and_controls_fail(self):
        census = load()
        self.assertEqual(census.verify(quiet=True), (1, 267, 251))
        doc, bodies = census.load()
        window, rows = doc["windows"][0], doc["relocations"][0]
        size = window["end"] - window["start"]
        free = [i for i in range(size) if not any(r["offset"] <= i < r["offset"] + 4 for r in rows)]
        for at in (free[0], free[len(free) // 2], free[-1]):
            for bit in (1, 0x80):
                bad = bytearray(bodies)
                bad[window["source"]["offset"] + at] ^= bit
                changed = json.loads(json.dumps(doc))
                changed["bodies_sha256"] = census.sha(bytes(bad))
                changed["windows"][0]["source"]["body_sha256"] = census.sha(bytes(bad[:size]))
                with self.assertRaisesRegex(ValueError, "outside relocations"):
                    census.verify(changed, bytes(bad), quiet=True)
        bad = bytearray(bodies)
        bad[free[0]] ^= 1
        with self.assertRaisesRegex(ValueError, "bodies.bin digest"):
            census.verify(doc, bytes(bad), quiet=True)
        shifted = json.loads(json.dumps(doc))
        shifted["windows"][0]["end"] -= 1
        with self.assertRaisesRegex(ValueError, "bad extent"):
            census.verify(shifted, bodies, quiet=True)
        moved = json.loads(json.dumps(doc))
        moved["windows"][0]["component"] = "exchange"
        with self.assertRaisesRegex(ValueError, "attribution"):
            census.verify(moved, bodies, quiet=True)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-request-rate-limiter-cell/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/node/Cargo.toml', 'harness/node/src/lib.rs', 'offline.log', 'specs.json', 'windows.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_registered_window_is_the_packet_window(self):
        packet = json.loads((PACKET / "windows.json").read_text())["windows"]
        shard = []
        pkt_bin = (PACKET / "bodies.bin").relative_to(ROOT).as_posix()
        for w in json.loads(SHARD.read_text())["windows"]:
            orig = w
            while orig and not (orig["id"].startswith("node115-re010-rrl-") and orig["source"]["path"] == pkt_bin):
                orig = orig.get("prior_candidate")
            if orig:
                self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                                 (orig["start"], orig["end"], orig["target_body_sha256"]))
                shard.append(orig)
        self.assertEqual(shard, packet)

    def test_lockfile_has_no_registry_sources(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
