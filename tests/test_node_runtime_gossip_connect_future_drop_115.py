"""Offline checks of the gossip connect async state machine drop at 0x2c83740 and 0x5a3c2b0 (RE-001 3906)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-gossip-connect-future-drop"
spec = importlib.util.spec_from_file_location("node_runtime_gossip_connect_future_drop", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class GossipConnectFutureDrop(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-gossip-connect-future-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'je.c', 'main.rs', 'offline.log', 'up.rs', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2c83740, 0x5a3c2b0])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (652, 584))
        self.assertTrue(all(w["relocation_qualified"] for w in c["windows"]))
        got = {x["got_slot"]: x["destination"] for x in c["windows"][0]["callees"] if "got_slot" in x}
        self.assertEqual(got[0x64df4a0], 0x635de30)
        self.assertEqual({got[0x64dfdc8], got[0x64dfdb8]}, {0x5ce8da0, 0x5ce86d0})

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        actual = json.loads(verify.SHARD.read_text())
        actual["windows"] = [w.get("prior_candidate") or w for w in actual["windows"]]
        self.assertEqual(actual, verify.shard(c))
        img = verify.Image()
        pool = (PACKET / "bodies.bin").read_bytes()
        for w in c["windows"]:
            body = pool[w["offset"]:w["offset"] + w["length"]]
            offs = [r["offset"] for r in w["relocations"]]
            tb = img.read(w["start"], w["length"])
            self.assertTrue(verify.masked_equal(body, offs, tb))
            bad = bytearray(body)
            bad[0] ^= 0xff
            self.assertFalse(verify.masked_equal(bytes(bad), offs, tb))

    def test_registered_once(self):
        for va in (0x2c83740, 0x5a3c2b0):
            rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                    for w in json.loads(p.read_text())["windows"] if w["start"] == va and w["target"] == "node115"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["component"], "node-runtime")


if __name__ == "__main__":
    unittest.main()
