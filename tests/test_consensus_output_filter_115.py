"""Check both #115 message filter paths, their common references and unwind moves."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-output-filter"
spec = importlib.util.spec_from_file_location("output_filter_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Changed:
    def __init__(self, original, byte=None, site=None):
        self.original, self.byte, self.site = original, byte, site
        self.secs, self.fdes, self.slots = original.secs, original.fdes, original.slots

    @property
    def data(self):
        return self

    def __getitem__(self, section):
        raw = self.original.data[section]
        if self.byte is not None and section.start <= self.byte < section.stop:
            i = self.byte - section.start
            return raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:]
        return raw

    def body(self, start, size):
        raw = self.original.body(start, size)
        if self.byte is not None and start <= self.byte < start+size:
            i = self.byte - start
            return raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:]
        return raw

    def frame(self, start):
        f = copy.deepcopy(self.original.frame(start))
        if self.site is not None:
            f["sites"].pop(self.site)
        return f


class OutputFilter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw = cls.image.body(v.START, v.SIZE)

    def test_replay(self):
        doc = json.loads(json.dumps(v.calculate(self.image)))
        self.assertEqual(doc, json.loads((HERE / "records.json").read_bytes()))
        self.assertEqual([len(t["offsets"]) for t in doc["tables"]], [9, 9])
        self.assertEqual(doc["compaction"]["stride"], 376)
        self.assertEqual(len(doc["routes"]), 12)

    def test_compiler_withheld_ranges(self):
        class Guard:
            secs, slots, fdes = self.image.secs, self.image.slots, self.image.fdes

            @property
            def data(guard):
                return guard

            def __getitem__(guard, key):
                for name in (".dynstr", ".dynsym", ".rela.dyn", ".rela.plt", ".plt"):
                    sec = guard.secs[name]
                    if key == slice(sec["offset"], sec["offset"] + sec["size"]):
                        return self.image.data[key]
                raise AssertionError("table read before placement")

            def body(guard, addr, length):
                self.assertEqual((addr, length), (v.MODE, 107))
                return self.image.body(addr, length)

        raw = (HERE / "object.bin").read_bytes()
        meta = json.loads((HERE / "compiler.json").read_bytes())
        placed, data, fields = v.materialize(Guard(), raw, meta)
        self.assertEqual(len(fields), 16)
        self.assertEqual(len(data), 72)
        self.assertEqual(placed, self.image.body(v.START, v.SIZE))
        self.assertEqual(data, (HERE / "tables.bin").read_bytes())
        self.assertEqual(sum(x == y for x, y in zip(raw, placed)), 608)
        mask = {r["offset"] + j for r in fields for j in range(4)}
        self.assertEqual(len(mask), 64)
        self.assertTrue(all(x == placed[i] for i, x in enumerate(raw) if i not in mask))

    def test_changed_object(self):
        raw = (HERE / "object.bin").read_bytes()
        meta = json.loads((HERE / "compiler.json").read_bytes())
        for i in (0, 201, 452):
            altered = bytearray(raw)
            altered[i] ^= 1
            with self.assertRaisesRegex(ValueError, "placed code"):
                v.compare(self.image, altered, meta)
        for i, field in enumerate(meta["fields"]):
            other = copy.deepcopy(meta)
            other["fields"][i]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "compiler fields"):
                v.compare(self.image, raw, other)
            altered = bytearray(raw)
            altered[field["offset"]] = 1
            with self.assertRaisesRegex(ValueError, "placeholder"):
                v.compare(self.image, altered, meta)

    def test_all_compiled_case_destinations(self):
        raw = (HERE / "object.bin").read_bytes()
        meta = json.loads((HERE / "compiler.json").read_bytes())
        for phase in range(2):
            for index in range(9):
                bad = copy.deepcopy(meta)
                bad["tables"][phase]["offsets"][index] += 1
                with self.assertRaisesRegex(ValueError, "placed tables"):
                    v.compare(self.image, raw, bad)
        bad = copy.deepcopy(meta)
        bad["frame"]["sites"][1][2] += 1
        with self.assertRaisesRegex(ValueError, "frame"):
            v.compare(self.image, raw, bad)

    def test_each_table_entry(self):
        sec = self.image.secs[".rodata"]
        for phase in (0, 1):
            table = v.table(self.image, self.raw, phase)
            base = int(table["address"], 16) - sec["address"] + sec["offset"]
            for cell in range(9):
                with self.subTest(phase=phase, cell=cell), self.assertRaisesRegex(ValueError, "tag routes"):
                    v.table(Changed(self.image, base + 4*cell), self.raw, phase)

    def reject(self, verify, offsets):
        for pos in offsets:
            with self.subTest(pos=hex(pos)), self.assertRaises(ValueError):
                data = bytearray(self.raw)
                data[pos] ^= 1
                verify(self.image, data)

    def test_round_sources(self):
        self.reject(v.phases, [0x43, 0x4e, 0x70, 0x98, 0xb9, 0xbf, 0xc5, 0xe5, 0x12d, 0x17a, 0x183, 0x19f, 0x1ab, 0xab, 0xbd, 0xc3, 0xd7, 0x137, 0x16c,
                              0x175, 0x17e, 0x191, 0x1a3, 0x1c0, 0x1da])

    def test_round_sources_are_derived_for_each_phase(self):
        tables = v.phases(self.image, self.raw)
        routes = [v.round_sources(self.raw, i, t["offsets"]) for i, t in enumerate(tables)]
        self.assertEqual(routes[0], routes[1])
        # Move one valid aligned vote displacement in each copy. A constant
        # answer from the fixture would silently lose this distinction.
        for i, pos in enumerate((0x43, 0x175)):
            altered = bytearray(self.raw)
            altered[pos] += 8
            observed = v.round_sources(altered, i, tables[i]["offsets"])
            self.assertEqual([k for k, pair in enumerate(zip(observed, routes[i]))
                              if pair[0] != pair[1]], [5, 6, 7])
            self.assertEqual(observed[5], "message+0x50")

    def test_mislabeled_fixture(self):
        import tempfile
        fixture = ROOT / "research/work-items/RE-008-node115-consensus-event-loop/filter.tsv"
        rows = fixture.read_text()
        self.assertIn("tag 1", rows)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "filter.tsv"
            path.write_text(rows.replace("tag 1", "tag 2", 1))
            with self.assertRaisesRegex(ValueError, "fixture"):
                v.fixture(path, v.round_sources(self.raw, 0, v.TAGS[0]))

    def test_mode_and_drop(self):
        self.reject(v.rejection, [0xeb, 0xf8, 0x1e8, 0x1f9, 0x205, 0x21b, 0x22c, 0x233, 0x239])
        for pos in (2, 32, 54, 61, 68, 84):
            with self.assertRaises(ValueError):
                v.rejection(Changed(self.image, v.MODE + pos), self.raw)

    def test_compaction_paths(self):
        self.reject(v.compaction, [0x1c, 0x56, 0x61, 0x69, 0x126, 0x1fe, 0x101, 0x109, 0x117, 0x1e2, 0x245, 0x25f,
                                   0x26d, 0x277, 0x281, 0x286, 0x295, 0x29a])

    def test_cleanup_regions(self):
        for index, (_, _, dest, _) in enumerate(self.image.frame(v.START)["sites"]):
            if dest:
                with self.assertRaisesRegex(ValueError, "exception routes"):
                    v.compaction(Changed(self.image, site=index), self.raw)

    def test_registry_layout(self):
        import hashlib
        import unwind_registry
        code = json.loads((HERE / "windows.json").read_bytes())["windows"]
        row, = code
        self.assertEqual((row["start"], row["end"]), (v.START, v.START + v.SIZE))
        self.assertTrue(unwind_registry.validate_unwind_record(row["unwind"], v.START, self.image))
        for r, filename in ((row, "linked.bin"), (row["prior_candidate"], "object.bin")):
            self.assertEqual(r["source"]["body_sha256"], hashlib.sha256((HERE / filename).read_bytes()).hexdigest())
        tables = json.loads((HERE / "data.json").read_bytes())["data_windows"]
        raw = (HERE / "tables.bin").read_bytes()
        self.assertEqual(len(tables), 2)
        for i, item in enumerate(tables):
            self.assertEqual((item["address"], item["size"]), (v.TABLE_BASE + 36*i, 36))
            self.assertEqual(item["source"]["offset"], 36*i)
            self.assertEqual(item["target_body_sha256"], hashlib.sha256(raw[36*i:36*i+36]).hexdigest())

    def test_manifest_is_exact(self):
        import hashlib
        names = ("README.md", "build.py", "compiler.json", "data.json", "filter.rs",
                 "linked.bin", "mode.rs", "object.bin", "records.json", "tables.bin",
                 "verify.py", "windows.json")
        expected = [hashlib.sha256((HERE / f).read_bytes()).hexdigest() + "  " + f for f in names]
        self.assertEqual((HERE / "MANIFEST.sha256").read_text().splitlines(), expected)
