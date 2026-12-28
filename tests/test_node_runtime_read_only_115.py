"""RE-012 #3927. Source replay and corruption controls for the 28 read-only references."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-runtime-read-only"
spec = spec_from_file_location("runtime_read_only", PACKET / "verify.py")
ro = module_from_spec(spec)
spec.loader.exec_module(ro)


class RuntimeReadOnly115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = ro.load_target()
        cls.audit = json.loads(ro.AUDIT.read_bytes())
        with tempfile.TemporaryDirectory() as folder:
            cls.entries = ro.objects(cls.image, ro.compile_probe(Path(folder)))
        cls.doc, cls.raw, cls.shard = ro.measure(cls.image, cls.entries, cls.audit)

    def test_compiler_and_sources_reproduce_the_shard(self):
        self.assertEqual(self.doc, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(self.raw, (PACKET / "objects.bin").read_bytes())
        self.assertEqual(self.shard, json.loads(ro.SHARD.read_bytes()))
        self.assertEqual((len(self.entries), len(self.raw)), (30, 932))
        self.assertEqual(len(self.doc["handlers"]), 4)
        sites = [s["address"] for obj in self.doc["objects"] for s in obj["references"]]
        self.assertEqual(len(set(sites)), 28)
        self.assertIn(0x94A8DC, sites)
        self.assertIn(0x94A8E6, sites)
        self.assertFalse(self.audit["registries"]["data without a window"].get(".rodata"))

    def test_every_changed_object_is_rejected(self):
        for base, data, *_ in self.entries:
            with self.subTest(address=hex(base)):
                for position in {0, len(data)-1}:
                    changed = bytearray(data)
                    changed[position] ^= 1
                    with self.assertRaisesRegex(ValueError, "object bytes"):
                        ro.check_bytes(self.image, base, changed)

    def test_displacement_and_load_bounds(self):
        md = ro.capstone.Cs(ro.capstone.CS_ARCH_X86, ro.capstone.CS_MODE_64)
        md.detail = True
        bodies = {w["start"]: w for w in self.audit["windows"]}
        for base, raw, _, _, sites in self.entries:
            for start, field, delta in sites:
                with self.subTest(start=hex(start), field=field):
                    args = self.image, md, bodies[start]
                    with self.assertRaisesRegex(ValueError, "displacement field"):
                        ro.reference(*args, field+1, base+delta, len(raw)-delta)
                    with self.assertRaisesRegex(ValueError, "RIP destination"):
                        ro.reference(*args, field, base+delta+1, len(raw)-delta)
        with self.assertRaisesRegex(ValueError, "load extends beyond"):
            ro.reference(self.image, md, bodies[0x564DF90], 195, 0x94A8E6, 15)

    def test_rejection_tag_order_and_copy_binding(self):
        values = {base: data for base, data, *_ in self.entries}
        self.assertEqual(values[0x60582B], values[0x93AC73])
        sizes = struct.unpack("<3Q", values[0x606F30])
        self.assertEqual(sizes, (17, 23, 31))
        self.assertEqual(values[0x606F30], values[0x93C688])
        labels = [values[0x60582B][sum(sizes[:i]):sum(sizes[:i+1])] for i in range(3)]
        with self.assertRaises(ValueError):
            ro.rejection(self.image, labels[::-1])
        wrong = struct.pack("<3i", *(int(self.image.slots[0x644B090+8*i], 16)-0x93C6A0 for i in range(3)))
        with self.assertRaisesRegex(ValueError, "object bytes"):
            ro.check_bytes(self.image, 0x93C6A0, wrong)

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, filename = line.split(None, 1)
            self.assertEqual(ro.digest((PACKET / filename).read_bytes()), digest, filename)
