"""Offline checks of the vec IntoIter drop over EVM tx groups (RE-001 3906)."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-evm-tx-group-iter-drop"
spec = importlib.util.spec_from_file_location("evm_tx_group_iter_drop", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class TxGroupIterDrop(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2826870, 0x3d63250, 0x59d5460])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (1278, 1169))
        for w in c["windows"]:
            eq = [x["callee_equal"] for x in w["callees"] if "callee_equal" in x]
            self.assertEqual((eq.count(True), eq.count(False)), (1, 2))

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        shard = json.loads(verify.SHARD.read_text())
        # Each shard row as this packet registered it; a dependency wave may have filled its relocation fields since.
        shard["windows"] = [unfilled(w, DEPENDENCY_WAVES) for w in shard["windows"]]
        self.assertEqual(shard, verify.shard(c))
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
