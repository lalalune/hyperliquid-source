"""Regression: bridge bvs verifier must cross-check records.json metadata."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-agy-bridge-bvs-callees"
spec = importlib.util.spec_from_file_location("bridge_bvs_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

UNWIND = {f: "equal" for f in ("result", "range", "cfa", "cie", "personality", "lsda", "types")}


def fixture():
    records = []
    offset = 0
    for tgt in verify.TARGETS:
        records.append({"id": tgt["id"], "offset": offset, "length": tgt["size"],
                        "unwind": dict(UNWIND), "relocations": [{"offset": 0, "addend": -4}]})
        offset += tgt["size"]
    return {"records": records, "total_bytes": offset, "total_relocations": 2}, offset


class BridgeBvsMetadataTests(unittest.TestCase):
    def test_exact_metadata_passes(self):
        rec, total = fixture()
        verify.check_record_metadata(rec, bytes(total), bytes(total))

    def test_tampered_metadata_rejected(self):
        rec, total = fixture()
        bad = copy.deepcopy(rec)
        bad["records"][0]["unwind"]["cfa"] = "different"
        with self.assertRaises(ValueError):
            verify.check_record_metadata(bad, bytes(total), bytes(total))
        bad = copy.deepcopy(rec)
        bad["records"][1]["offset"] += 1
        with self.assertRaises(ValueError):
            verify.check_record_metadata(bad, bytes(total), bytes(total))
        bad = copy.deepcopy(rec)
        bad["total_relocations"] = 99
        with self.assertRaises(ValueError):
            verify.check_record_metadata(bad, bytes(total), bytes(total))
        bad = copy.deepcopy(rec)
        bad["records"][0]["relocations"][0]["addend"] = 0
        with self.assertRaises(ValueError):
            verify.check_record_metadata(bad, bytes(total), bytes(total))


if __name__ == "__main__":
    unittest.main()
