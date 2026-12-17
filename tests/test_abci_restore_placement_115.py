"""RE-009, issue #3923. Offline controls for the single ABCI read wrapper."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from byte_progress import load_registry

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-restore-placement"
spec = importlib.util.spec_from_file_location("restore_placement", PACKET / "verify.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class RestorePlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (PACKET / "source.bin").read_bytes()
        cls.linked = (PACKET / "linked.bin").read_bytes()
        record = json.loads((PACKET / "records.json").read_bytes())
        cls.rows = record["relocations"]
        cls.refs = record["bindings"]

    def test_authenticated_fde_and_registry(self):
        probe.verify()
        registry = load_registry(probe.ROOT)
        window, = [w for w in registry["windows"] if w["target"] == "node115"
                   and w["start"] < probe.END and w["end"] > probe.START]
        self.assertEqual(window["component"], "abci")
        self.assertIsNone(window["relocations"])
        self.assertEqual(window["source"]["body_sha256"], probe.digest(self.linked))
        self.assertEqual(window["prior_candidate"]["source"]["body_sha256"], probe.digest(self.source))

    def test_blind_prediction_and_peer_damage(self):
        image = bytearray(probe.elf.TARGET.read_bytes())
        offset, _ = probe.elf.file_mapping(image, probe.elf.sections(image), probe.START, 101, True)
        image[offset:offset+101] = bytes(101)
        refs, _ = probe.bindings(image)
        self.assertEqual(probe.place(self.source, self.rows, refs), self.linked)
        peer, _ = probe.elf.file_mapping(image, probe.elf.sections(image), 0x5485E13, 7, True)
        image[peer + 3] ^= 1
        with self.assertRaisesRegex(ValueError, "diagnostic disagreement"):
            probe.bindings(image)

    def test_each_bad_destination_survives_mask_only(self):
        for role, address in self.refs.items():
            wrong = probe.place(self.source, self.rows, {**self.refs, role: address + 1})
            self.assertTrue(probe.compare(wrong, self.linked, self.rows)["relocation_qualified"])
            self.assertNotEqual(wrong, self.linked)

    def test_corrupt_source_or_relocations(self):
        damaged = bytearray(self.source)
        damaged[17] ^= 1
        self.assertFalse(probe.compare(damaged, self.linked, self.rows)["relocation_qualified"])
        for rows in [self.rows[1:], self.rows[::-1], [dict(self.rows[0], addend=0), *self.rows[1:]]]:
            with self.assertRaises(ValueError):
                probe.place(self.source, rows, self.refs)
        with self.assertRaises(ValueError):
            probe.place(self.source[:-1], self.rows, self.refs)
