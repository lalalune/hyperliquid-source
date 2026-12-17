"""Static checks for pending removal expiry, issue #3914."""
import importlib.util
import json
from pathlib import Path
import unittest


PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-l1shared-low-pending-prune"
SPEC = importlib.util.spec_from_file_location("pending_prune_115", PACKET / "verify.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class PendingPruneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.elf = probe.Elf((probe.ROOT / "artifacts/node/115/hl-node").read_bytes())

    def test_complete_comparison(self):
        self.assertEqual(self.record["calls"], probe.CALLS)
        r = self.record
        self.assertEqual(probe.digest(self.elf.data), r["target_sha256"])
        target = self.elf.read(probe.START, probe.END - probe.START)
        self.assertEqual(target.hex(), r["target_hex"])
        source = (PACKET / "body.bin").read_bytes()
        self.assertEqual(source.hex(), r["compiled_hex"])
        result = probe.assess(source, target, r["compiled_start"], r["fields"])
        self.assertEqual(result, r["byte_comparison"])
        self.assertEqual(result["equal_non_relocation_bytes"], 988)
        self.assertEqual(probe.mutations(r), 2093)
        for name, value in r["source_hashes"].items():
            self.assertEqual(probe.digest((PACKET / "probe" / name).read_bytes()), value)

    def test_destinations(self):
        for va, name in [(0x64df568, "memmove"), (0x63f0a50, "_Unwind_Resume")]:
            self.assertEqual(probe.imported(self.elf, va, name),
                             self.record["imports"][name]["target_slot"])
        self.assertEqual(self.elf.relative(0x64df4a0), probe.sweep.DEALLOC)
        with self.assertRaisesRegex(ValueError, "wrong dynamic symbol"):
            probe.imported(self.elf, 0x64dfb50, "memmove")
        fields = self.record["fields"].copy()
        fields[1] = dict(fields[1], target_va=probe.FOLD)
        target = bytearray.fromhex(self.record["target_hex"])
        target[303:307] = (probe.FOLD - probe.START - 307).to_bytes(4, "little", signed=True)
        with self.assertRaises(ValueError):
            probe.assess((PACKET / "body.bin").read_bytes(), target,
                         self.record["compiled_start"], fields)

    def test_tree_boundaries(self):
        for addr, count in [(probe.LOWER, 0), (probe.NEXT, 0), (probe.FOLD, 0), (probe.DROP, 14)]:
            f = next(f for f in self.record["fields"] if f["target_va"] == addr)
            raw = self.elf.read(addr, f["symbol_size"])
            diagnostic = self.record["helpers"][hex(addr)]
            self.assertEqual(probe.digest(raw), diagnostic["target_sha256"])
            self.assertEqual(len(diagnostic["non_relocation_differences"]), count)

    def test_inlined_deadline(self):
        r = self.record["iterator"]
        source = (PACKET / "iterator.bin").read_bytes()
        target = self.elf.read(probe.NEXT, 592)
        self.assertEqual(source.hex(), r["compiled_hex"])
        self.assertEqual(target.hex(), r["target_hex"])
        self.assertEqual(self.elf.relative(probe.GROW_SLOT), 0x43bc600)
        self.assertEqual(probe.assess(source, target, r["compiled_start"], r["fields"],
                                      *probe.ITER_ARGS)["equal_non_relocation_bytes"], 584)
        self.assertEqual(probe.mutations(r, *probe.ITER_ARGS), 1186)
        self.assertEqual(r["helpers"]["remove"]["non_relocation_differences"], [])
        # Changing JA to JAE would keep entries exactly at the deadline.
        self.assertEqual(target[0xb2], 0x77)
        changed = bytearray(target)
        changed[0xb2] = 0x73
        with self.assertRaises(ValueError):
            probe.assess(source, changed, r["compiled_start"], r["fields"], *probe.ITER_ARGS)
