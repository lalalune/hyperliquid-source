"""RE-001 (#3922 / #3918 / #3924): node #115 evm-rpc signed tx signature & hash map serializer (0x298a000, 322 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3922-evm-rpc-tx-sig-flatten-298a000"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("evm_rpc_tx_sig_flatten_298a000_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class EvmRpcTxSigFlatten298a000Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 322)
        self.assertEqual(res["raw_equal_bytes"], 278)
        self.assertEqual(res["non_relocation_bytes"], 278)
        self.assertEqual(res["equal_non_relocation_bytes"], 278)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(
            res["raw_difference_offsets"],
            [
                24, 25, 26, 27,
                151, 152, 153, 154,
                161, 162, 163, 164,
                187, 188, 189, 190,
                197, 198, 199, 200,
                213, 214, 215, 216,
                233, 234, 235, 236,
                254, 255, 256, 257,
                269, 270, 271, 272,
                297, 298, 299, 300,
                310, 311, 312, 313,
            ],
        )
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 7)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x298a000")
        self.assertEqual(self.doc["target"]["va_end"], "0x298a142")
        self.assertEqual(self.doc["target"]["bytes"], 322)
        self.assertEqual(self.doc["target"]["fde_index"], 33904)
        self.assertEqual(self.doc["target"]["fde_va"], "0xd72c88")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["direct_call_sites"], ["0x22d9f92"])
        self.assertEqual(self.doc["target"]["direct_call_count"], 1)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertEqual(self.doc["target"]["rela_dyn_ref_count"], 0)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 11)
        self.assertEqual(
            [w["target_va"] for w in self.doc["external_witnesses"]],
            [
                "0x2961fa0",
                "0x5ea95f",
                "0x25b3530",
                "0x5ea960",
                "0x25b3530",
                "0x5ea958",
                "0x250efb0",
                "0x5eabb3",
                "0x250efb0",
                "0x459eb4",
                "0x2595d80",
            ],
        )
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xd72c88`", readme_text)
        self.assertIn("CIE 0xca6ed8", readme_text)

    def test_only_the_registered_window_overlaps(self):
        found = []
        paths = []
        bw_main = ROOT / "research/byte-windows.json"
        if bw_main.is_file():
            paths.append(bw_main)
        bw_dir = ROOT / "research/byte-windows"
        if bw_dir.is_dir():
            paths.extend(sorted(bw_dir.glob("*.json")))
        for fp in paths:
            doc = json.loads(fp.read_text(encoding="utf-8"))
            wins = doc.get("windows", []) if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
            for w in wins:
                if isinstance(w, dict) and w.get("target") == "node115" and "start" in w and "end" in w:
                    if w["start"] < 0x298A142 and 0x298A000 < w["end"]:
                        found.append((w["id"], w["start"], w["end"]))
        self.assertEqual(found, [("sw1226-unknown-small-298a000", 0x298A000, 0x298A142)])

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3922-evm-rpc-tx-sig-flatten-298a000/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'verify.py'])
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
