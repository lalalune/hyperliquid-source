"""Offline checks of the whole L1Map::retain amount reset copies (RE-001 3906)."""
import sys
import importlib.util
import json
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
<<<<<<< HEAD
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
=======
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
>>>>>>> origin/main
PACKET = ROOT / "research/work-items/RE-001-node115-exchange-l1map-retain-reset"
spec = importlib.util.spec_from_file_location("exchange_l1map_retain_reset", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class L1MapRetainReset(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2dceaf0, 0x4de0910, 0x4de2e00])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (4002, 3928))
        for w in c["windows"]:
            eq = [x["callee_equal"] for x in w["callees"] if "callee_equal" in x]
            self.assertEqual((eq.count(True), eq.count(False)), (4, 2))

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
<<<<<<< HEAD
        live = json.loads(verify.SHARD.read_bytes())
        live["windows"] = as_registered(live["windows"], PACKET.name)
        self.assertEqual(live, verify.shard(c))
=======
        shard = json.loads(verify.SHARD.read_text())
        shard["windows"] = packet_rows(ROOT, shard["windows"], PACKET.name)
        self.assertEqual(shard, verify.shard(c))
>>>>>>> origin/main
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


if __name__ == "__main__":
    unittest.main()
