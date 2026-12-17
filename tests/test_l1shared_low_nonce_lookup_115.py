"""Issue #3914. Preserve the #115 nonce lookup byte result and the negative verdict."""
import importlib.util
import json
from pathlib import Path
import unittest


PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-l1shared-low-nonce-lookup"
SPEC = importlib.util.spec_from_file_location("nonce_lookup_115", PACKET / "verify.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class LookupTests(unittest.TestCase):
    def test_partial(self):
        r = json.loads((PACKET / "records.json").read_bytes())
        raw = (probe.ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(probe.digest(raw), r["target_sha256"])
        target = probe.Elf(raw)
        self.assertEqual(target.relative(0x64e7ee8), probe.START)
        captured = target.read(probe.START, probe.END - probe.START)
        self.assertEqual(captured.hex(), r["target_hex"])
        self.assertEqual(probe.assess(bytes.fromhex(r["compiled_hex"]), captured,
                                      r["compiled_start"], r["fields"]), r["byte_comparison"])
        self.assertEqual(r["unresolved_location_offsets"], [284, 300])
        self.assertFalse(r["eligible_for_registration"])
        self.assertEqual(probe.mutations(r), 633)
        for name, value in r["source_hashes"].items():
            self.assertEqual(probe.digest((PACKET / "probe" / name).read_bytes()), value)
