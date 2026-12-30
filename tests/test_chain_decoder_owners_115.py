"""Three same-shape node #115 decoders have distinct literal-established owners."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-chain-decoder-owners"
TARGET = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

spec = importlib.util.spec_from_file_location("chain_decoder_owners", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


@unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary required")
class ChainDecoderOwners115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observed = verify.build()

    def test_records_reproduce(self):
        self.assertEqual(json.dumps(self.observed, indent=2) + "\n", (PACKET / "records.json").read_text())

    def test_shared_body_is_a_negative_control_not_a_name(self):
        cases = self.observed["cases"]
        self.assertEqual(len({case["outer_comparison"]["source_index"] for case in cases}), 1)
        self.assertEqual({case["identified_type"] for case in cases}, {"ProposalCategory", "Chain", "BoleOperation"})
        self.assertEqual(sum(case["identified_type"] == "Chain" for case in cases), 1)

    def test_registry_and_replay_restore(self):
        windows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"]}
        current = [windows[case["window_id"]] for case in verify.CASES]
        sys.path.insert(0, str(verify.OWNER_PACKET))
        try:
            import moved
            old = moved.restore(current)
        finally:
            sys.path.remove(str(verify.OWNER_PACKET))
        for before, case in zip(old, verify.CASES):
            self.assertEqual(before["component"], "action-wire")
            self.assertEqual(before["label"], "Deserialize for Chain")
        self.assertEqual([w["component"] for w in current], ["staking", "constants", "exchange"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-chain-decoder-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'records.json', 'target-relocations.txt', 'target.objdump.txt', 'verify.py'])
        listed = dict(reversed(line.split("  ")) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
