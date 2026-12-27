"""RE-001 (#3922): node #115 evm-rpc JSON flattened EVM log serializer (0x50b4120, 283 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3922-evm-rpc-log-json-ser-50b4120"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x50B4120, 0x50B423B


def load_verifier():
    spec = importlib.util.spec_from_file_location("evm_rpc_log_json_ser_50b4120_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class EvmRpcLogJsonSer50b4120Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, call_sites, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 283)
        self.assertEqual(res["raw_equal_bytes"], 245)
        self.assertEqual(res["non_relocation_bytes"], 243)
        self.assertEqual(res["equal_non_relocation_bytes"], 243)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(call_sites, 2)
        self.assertEqual(rejected, 9)

    def test_target_identity_and_honest_scope(self):
        target = self.doc["target"]
        self.assertEqual(target["sha256"], DIGEST)
        self.assertEqual((target["va_start"], target["va_end"]), ("0x50b4120", "0x50b423b"))
        self.assertEqual((target["bytes"], target["fde_index"]), (283, 99347))
        self.assertEqual((target["fde_va"], target["cie_va"]), ("0xf4ea3c", "0xca6ed8"))
        self.assertIsNone(target["lsda"])
        self.assertEqual(target["direct_call_count"], 2)
        self.assertEqual(target["direct_call_sites"], ["0x5084770", "0x50847d5"])
        self.assertEqual(target["tail_call_count"], 0)
        self.assertEqual(target["rela_dyn_refs"], [])
        self.assertEqual(
            self.doc["data_witnesses"]["rodata_literals"],
            {
                "0x93e634": "topics",
                "0x45a158": "data",
                "0x91c251": "internal error: entered unreachable code",
            },
        )
        self.assertEqual(len(self.doc["external_witnesses"]), 10)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["registered_in_byte_windows"])

    def test_only_the_registered_window_overlaps(self):
        found = []
        paths = [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]
        checked = 0
        for path in paths:
            doc = json.loads(path.read_text(encoding="utf-8"))
            for w in doc.get("windows", []) if isinstance(doc, dict) else doc:
                if isinstance(w, dict) and w.get("target") == "node115" and "start" in w and "end" in w:
                    checked += 1
                    if w["start"] < END and START < w["end"]:
                        found.append((w["id"], w["start"], w["end"]))
        self.assertGreater(checked, 0)
        self.assertEqual(found, [("node115-flat-log-50b4120", START, END)])

    def test_manifest_hashes_match(self):
        lines = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 8)
        self.assertEqual(self.verifier.check_manifest(), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
