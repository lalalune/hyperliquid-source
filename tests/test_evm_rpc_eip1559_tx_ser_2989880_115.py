"""RE-001 (#3922 / #3918 / #3924): node #115 evm-rpc signed EIP-1559 tx JSON map serializer (0x2989880, 582 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3922-evm-rpc-eip1559-tx-ser-2989880"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("evm_rpc_eip1559_tx_ser_2989880_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class EvmRpcEip1559TxSer2989880Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 582)
        self.assertEqual(res["raw_equal_bytes"], 494)
        self.assertEqual(res["non_relocation_bytes"], 494)
        self.assertEqual(res["equal_non_relocation_bytes"], 494)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(
            res["raw_difference_offsets"],
            [
                16, 17, 18, 19,
                72, 73, 74, 75,
                92, 93, 94, 95,
                121, 122, 123, 124,
                141, 142, 143, 144,
                162, 163, 164, 165,
                182, 183, 184, 185,
                203, 204, 205, 206,
                223, 224, 225, 226,
                248, 249, 250, 251,
                268, 269, 270, 271,
                291, 292, 293, 294,
                306, 307, 308, 309,
                327, 328, 329, 330,
                340, 341, 342, 343,
                365, 366, 367, 368,
                375, 376, 377, 378,
                400, 401, 402, 403,
                413, 414, 415, 416,
                529, 530, 531, 532,
                557, 558, 559, 560,
                570, 571, 572, 573,
            ],
        )
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 7)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x2989880")
        self.assertEqual(self.doc["target"]["va_end"], "0x2989ac6")
        self.assertEqual(self.doc["target"]["bytes"], 582)
        self.assertEqual(self.doc["target"]["fde_index"], 33902)
        self.assertEqual(self.doc["target"]["fde_va"], "0xd72c18")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["direct_call_sites"], ["0x22da2a3"])
        self.assertEqual(self.doc["target"]["direct_call_count"], 1)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertEqual(self.doc["target"]["rela_dyn_ref_count"], 0)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 22)
        self.assertEqual(
            [w["target_va"] for w in self.doc["external_witnesses"]],
            [
                "0x260fbd0",
                "0x6018cd", "0x250e2a0",
                "0x6018d4", "0x250e2a0",
                "0x6018d9", "0x250e2a0",
                "0x6018e8", "0x250e8f0",
                "0x6018f4", "0x250e8f0",
                "0x6018dc", "0x250ebe0",
                "0x6018de", "0x25b3530",
                "0x601908", "0x262d7e0",
                "0x6018e3", "0x25a2fc0",
                "0x22de4b0",
                "0x459eb4", "0x2595d80",
            ],
        )
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xd72c18`", readme_text)
        self.assertIn("CIE 0xca6ed8", readme_text)

    def test_no_overlap_with_byte_windows(self):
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
                    self.assertFalse(
                        w["start"] < 0x2989AC6 and 0x2989880 < w["end"],
                        f"Unexpected overlap with {w.get('id')} in {fp.name}",
                    )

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
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3922-evm-rpc-eip1559-tx-ser-2989880/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'verify.py'])
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
