"""Static checks of the cross-registry job, independent of a Cargo build."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-002-i11389-rayon-cross-job")
spec = spec_from_file_location("rayon_cross", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class CrossJob(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.raw, cls.fields, cls.data, cls.frame = r.archived()

    def test_replay(self):
        linked = r.inspect(self.image, self.raw, self.fields, self.data, self.frame)
        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["source_sha256"], r.digest((PACKET / "job.rs").read_bytes()))
        self.assertEqual(doc["raw_sha256"], r.digest(self.raw))
        self.assertEqual(doc["placed_sha256"], r.digest(linked))
        self.assertEqual(linked, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(doc["bindings"], list(map(list, r.BINDINGS)))
        self.assertEqual(doc["borrowed_size"], 481)

    def test_worker_tls(self):
        for pos in range(38, 45):
            raw = bytearray(self.raw)
            raw[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                r.place(raw, self.fields)

    def test_fields(self):
        for index, key, wrong in ((3, "symbol", self.fields[1]["symbol"]),
                                  (2, "kind", 2), (19, "addend", 0), (18, "tls_offset", -0x488)):
            fields = deepcopy(self.fields)
            fields[index][key] = wrong
            with self.subTest(field=index), self.assertRaises(ValueError):
                r.place(self.raw, fields)

    def test_non_worker_location(self):
        data = deepcopy(self.data)
        data["277"]["line"] = 521
        with self.assertRaisesRegex(ValueError, "panic location"):
            r.references(self.image, data)

    def test_unwind(self):
        for key in ("cie", "cfa", "lsda", "sites"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                r.check_frame({**self.frame, key: b""}, self.image.frame(r.VA))


if __name__ == "__main__":
    unittest.main()
