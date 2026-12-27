"""Test consensus field selection independently of the six destination bodies."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-consensus-placement"
spec = importlib.util.spec_from_file_location("consensus_placements", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Guard:
    def __init__(self, image):
        self.image = image
        self.fdes, self.secs, self.slots = image.fdes, image.secs, image.slots

    @property
    def data(self):
        return self

    def __getitem__(self, key):
        allowed = (".data.rel.ro", ".rodata", ".dynsym", ".dynstr", ".rela.dyn", ".rela.plt", ".plt")
        if not isinstance(key, slice) or not any(
            key.start == self.secs[n]["offset"] and key.stop == key.start + self.secs[n]["size"]
            for n in allowed
        ):
            raise AssertionError("unexpected file access")
        return self.image.data[key]

    def body(self, addr, size):
        if any(addr < self.fdes[a]["end"] and addr + size > a for a in v.STARTS):
            raise AssertionError("withheld body")
        return self.image.body(addr, size)


class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.roles = json.loads((HERE / "roles.json").read_bytes())
        cls.guarded = Guard(cls.image)
        cls.callees = v.registered(cls.guarded, cls.roles)
        cls.imports = v.imports(cls.guarded)
        cls.data, cls.copies = v.data_bindings(cls.guarded, cls.callees)

    def test_withheld(self):
        result, copies = v.predict(self.guarded, self.roles)
        self.assertEqual(copies, 47)
        self.assertEqual(len(result), 6)
        self.assertEqual(sum(len(row[3]) for row in result), 51)
        linked = b"".join(row[2] for row in result)
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())
        self.assertEqual(len(linked), 4076)
        self.assertEqual(linked, b"".join(self.image.body(a, len(raw)) for a, raw, _, _ in result))

    def test_stored_report(self):
        blob, doc = v.calculate(self.image)
        self.assertEqual(doc, json.loads((HERE / "records.json").read_bytes()))
        self.assertEqual(sum(r["raw_before"] for r in doc["records"]), 3889)
        self.assertEqual(len(blob), 4076)

    def test_missing_or_bad_field(self):
        for row in self.roles["functions"]:
            raw, fields = v.compiler(row)
            for i, (pos, kind, addend) in enumerate(fields):
                args = row["roles"], self.callees, self.imports, self.data
                changed = bytearray(raw)
                changed[pos] = 1
                with self.assertRaisesRegex(ValueError, "placeholder"):
                    v.place(self.guarded, row["start"], changed, fields, *args)
                with self.assertRaisesRegex(ValueError, "field list"):
                    v.place(self.guarded, row["start"], raw, fields[:i] + fields[i+1:], *args)
                wrong = fields.copy()
                wrong[i] = pos, kind, addend + 1
                with self.assertRaisesRegex(ValueError, "addend"):
                    v.place(self.guarded, row["start"], raw, wrong, *args)

    def test_round_helpers_cannot_be_swapped(self):
        row = self.roles["functions"][-1]
        raw, fields = v.compiler(row)
        roles = copy.deepcopy(row["roles"])
        i, j = (next(k for k, (pos, _) in enumerate(roles) if pos == p) for p in (209, 273))
        roles[i][1], roles[j][1] = roles[j][1], roles[i][1]
        linked, _ = v.place(self.guarded, row["start"], raw, fields, roles,
                            self.callees, self.imports, self.data)
        self.assertNotEqual(linked, self.image.body(row["start"], len(raw)))

    def test_missing_or_ambiguous_slot(self):
        row = self.roles["functions"][0]
        raw, fields = v.compiler(row)
        addr = self.callees[row["roles"][0][1]]
        slot, = v.pointers(self.guarded, addr, ".got")
        for duplicate in (False, True):
            guard = Guard(self.image)
            guard.slots = self.image.slots.copy()
            if duplicate:
                other = slot + 8 if guard.slots.get(slot + 8) != hex(addr) else slot - 8
                guard.slots[other] = hex(addr)
            else:
                del guard.slots[slot]
            with self.assertRaisesRegex(ValueError, "callee slot"):
                v.place(guard, row["start"], raw, fields, row["roles"],
                        self.callees, self.imports, self.data)

    def test_location_ambiguity(self):
        for values in ([], [8, 12]):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                v.nearest(values, 10)
        self.assertEqual(v.nearest([14, 8], 10), 8)

    def test_changed_visitor(self):
        class Changed(Guard):
            def body(self, addr, size):
                data = super().body(addr, size)
                return bytes(size) if addr == 0x480e15b else data
        with self.assertRaisesRegex(ValueError, "visitor instruction"):
            v.data_bindings(Changed(self.image), self.callees)

    def test_changed_registered_body(self):
        class Changed(Guard):
            def body(self, addr, size):
                data = super().body(addr, size)
                return bytes(size) if addr == 0x28b1ab0 else data
        with self.assertRaisesRegex(ValueError, "callee digest"):
            v.registered(Changed(self.image), self.roles)
