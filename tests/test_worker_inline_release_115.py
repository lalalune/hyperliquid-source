"""Replay #3927 against the local node image and reject isolated mutations."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-012-node115-time-lock-worker-cleanup")
spec = spec_from_file_location("worker_inline", PACKET / "inline.py")
inline = module_from_spec(spec)
spec.loader.exec_module(inline)


class WorkerRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = inline.load()

    def test_replay(self):
        self.assertEqual(inline.verify(self.image) + "\n", (PACKET / "inline.log").read_text())

    def test_instruction_controls(self):
        image = self.image
        self.addCleanup(setattr, image, "data", image.data)
        image.data = bytearray(image.data)
        for address in (0x5a363e0, 0x5a36416, 0x5a3644a, 0x5a3646e, 0x5a36492,
                        0x5a37fc3, 0x5a37fd8, 0x5a38023, 0x5a38fc9, 0x5a392d9, 0x5a51a15):
            with self.subTest(at=hex(address)):
                index = image._offset(".text", address)
                image.data[index] ^= 1
                try:
                    with self.assertRaises(ValueError):
                        inline.verify(image)
                finally:
                    image.data[index] ^= 1

    def test_wrong_landing_pad(self):
        frame = self.image.frame(inline.WORKER)
        sites = frame["sites"]
        index = next(i for i, row in enumerate(sites) if row[0] == 0x506)
        old = sites[index]
        # Keep the protected range and action, redirect to the second row's pad.
        sites[index] = old[:2] + (0x5a391ee - inline.WORKER, old[3])
        try:
            with self.assertRaisesRegex(ValueError, "LSDA"):
                inline.verify(self.image)
        finally:
            sites[index] = old
