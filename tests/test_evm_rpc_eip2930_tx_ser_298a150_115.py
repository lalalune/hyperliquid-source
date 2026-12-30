"""RE-001 (#3922 / #3918 / #3924): node #115 evm-rpc signed EIP-2930 tx JSON map serializer (0x298a150, 537 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3922-evm-rpc-eip2930-tx-ser-298a150"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("evm_rpc_eip2930_tx_ser_298a150_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class EvmRpcEip2930TxSer298a150Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 537)
        self.assertEqual(res["raw_equal_bytes"], 457)
        self.assertEqual(res["non_relocation_bytes"], 457)
        self.assertEqual(res["equal_non_relocation_bytes"], 457)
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
                246, 247, 248, 249,
                261, 262, 263, 264,
                282, 283, 284, 285,
                295, 296, 297, 298,
                320, 321, 322, 323,
                330, 331, 332, 333,
                355, 356, 357, 358,
                368, 369, 370, 371,
                484, 485, 486, 487,
                512, 513, 514, 515,
                525, 526, 527, 528,
            ],
        )
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 7)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x298a150")
        self.assertEqual(self.doc["target"]["va_end"], "0x298a369")
        self.assertEqual(self.doc["target"]["bytes"], 537)
        self.assertEqual(self.doc["target"]["fde_index"], 33905)
        self.assertEqual(self.doc["target"]["fde_va"], "0xd72cc0")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["direct_call_sites"], ["0x22da4e5"])
        self.assertEqual(self.doc["target"]["direct_call_count"], 1)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertEqual(self.doc["target"]["rela_dyn_ref_count"], 0)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 20)
        self.assertEqual(
            [w["target_va"] for w in self.doc["external_witnesses"]],
            [
                "0x260fbd0",
                "0x6018cd", "0x250e2a0",
                "0x6018d4", "0x250e2a0",
                "0x459ac8", "0x250e8f0",
                "0x6018d9", "0x250e2a0",
                "0x6018dc", "0x250ebe0",
                "0x6018de", "0x25b3530",
                "0x601908", "0x262d7e0",
                "0x6018e3", "0x25a2fc0",
                "0x22de4b0",
                "0x459eb4", "0x2595d80",
            ],
        )
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xd72cc0`", readme_text)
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
                        w["start"] < 0x298A369 and 0x298A150 < w["end"],
                        f"Unexpected overlap with {w.get('id')} in {fp.name}",
                    )

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3922-evm-rpc-eip2930-tx-ser-298a150/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
