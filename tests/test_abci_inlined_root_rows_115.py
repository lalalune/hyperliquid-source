"""RE-009 #3923. Replay the retained code and data placements without rebuilding Rust."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, compare_data
from elf_index import sections

PACKET = ROOT / "research/work-items/RE-009-node115-abci-inlined-root-rows"
with patch.object(sys, "path", sys.path.copy()):
    REPLAY = runpy.run_path(str(PACKET / "replay.py"))


def sha(body):
    return hashlib.sha256(body).hexdigest()


class InlinedRootRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.code = (PACKET / "bodies.bin").read_bytes()
        cls.tables = (PACKET / "tables.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.registration = REPLAY["registered"](lambda name: (ROOT / name).read_bytes())
        cls.sections = {s["name"]: s for s in sections(cls.target)}
        s = cls.sections[".rela.dyn"]
        cls.relative = {address: (info, addend) for address, info, addend in struct.iter_unpack(
            "<QQq", cls.target[s["offset"]:s["offset"] + s["size"]]) if info == 8}

    def native(self, section, address, size):
        s = self.sections[section]
        k = address - s["address"]
        self.assertTrue(0 <= k and k + size <= s["size"])
        return self.target[s["offset"] + k:s["offset"] + k + size]

    def test_code_and_destination_mutations(self):
        self.assertEqual(self.doc["target_sha256"], sha(self.target))
        for r in self.doc["records"]:
            start, size = r["start"], r["end"] - r["start"]
            native = self.native(".text", start, size)
            k = r["source_offset"]
            body = self.code[k:k + size]
            self.assertEqual(sha(native), r["target_body_sha256"])
            self.assertEqual(sha(body), r["source_body_sha256"])
            fields = r["relocations"]
            self.assertEqual(compare(body, native, fields), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            placed = bytearray(body)
            for rel, link in zip(fields, r["bindings"], strict=True):
                off = rel["offset"]
                va = int(link["target"], 16)
                self.assertEqual(placed[off:off + 4], bytes(4))
                struct.pack_into("<i", placed, off, va + rel["addend"] - start - off)
                if rel["kind"] == 9:
                    self.assertEqual(self.relative[va], (8, int(link["through"], 16)))
                changed = bytearray(native)
                changed[off] ^= 1
                self.assertTrue(compare(body, changed, fields)["relocation_qualified"])
                self.assertNotEqual(placed[off:off + 4], changed[off:off + 4])
            self.assertEqual(native, placed)
            self.assertEqual(sha(placed), r["placed_sha256"])
            placed[0] ^= 1
            self.assertFalse(compare(body, placed, fields)["relocation_qualified"])
            self.assertEqual(r["compiler_frame"]["lsda"], r["target_frame"]["lsda"])

    def test_complete_typed_tables_and_method_bindings(self):
        rows = self.doc["tables"]
        expected = {
            0x647A628: (344, 0x3D8E1F0, 0x3D1D470, 0x3D1D3E0),
            0x6493458: (64, 0, 0x4307310, 0x4307290),
            0x6469D00: (184, 0x36E0A20, 0x4426B20, 0x4426AA0),
            0x6477C00: (184, 0x3D09140, 0x44E6290, 0x44E6200),
            0x6484920: (272, 0x4234100, 0x44EB3E0, 0x44EB360),
            0x647A010: (1296, 0x3D93110, 0x4504270, 0x43D1030),
        }
        methods = {r["start"]: r for r in self.doc["records"]}
        self.assertEqual({r["address"] for r in rows}, set(expected))
        self.assertEqual(len(self.tables), 240)
        self.assertEqual(len(self.code), 8621)
        self.assertEqual(len(methods), 17)
        self.assertEqual(sum(len(m["relocations"]) for m in methods.values()), 138)
        for r in rows:
            va, n, k = r["address"], r["size"], r["source_offset"]
            size, drop, visit, constructor = expected[va]
            native, model = self.native(".data.rel.ro", va, n), self.tables[k:k + n]
            self.assertEqual(n, 40)
            self.assertEqual(model, native)
            self.assertEqual(struct.unpack("<5Q", model), (0, size, 8, 0, 0))
            slots = r["relocations"]
            self.assertEqual(compare_data(model, native, slots, self.relative, va), r["comparison"])
            self.assertEqual([s["addend"] for s in slots], [v for v in (drop, visit, constructor) if v])
            for method, rel in zip(r["slots"], slots, strict=True):
                self.assertEqual((method["kind"], method["addend"]), (1, 0))
                self.assertEqual((rel["offset"], rel["kind"], rel["addend"]),
                                 (method["offset"], 8, int(method["target"], 16)))
                body = methods[rel["addend"]]
                self.assertEqual(method["target_body_sha256"], body["target_body_sha256"])
                if rel["addend"] == 0x3D93110:
                    self.assertEqual((method["source_size"], method["target_size"]), (679, 982))
                    self.assertEqual(body["mode"], "owned")
                else:
                    self.assertEqual(method["source_body_sha256"], body["source_body_sha256"])
                    self.assertEqual(method["symbol"], body["symbol"])
                    self.assertEqual(body["mode"], "visitors")
            redirected = [dict(slots[0], addend=slots[0]["addend"] + 1), *slots[1:]]
            with self.assertRaises(ValueError):
                compare_data(model, native, redirected, self.relative, va)
            with self.assertRaises(ValueError):
                compare_data(model, native, slots[1:], self.relative, va)
        # Both rows occupy 184 bytes, and their unrelocated data are identical.
        self.assertEqual(self.tables[80:120], self.tables[120:160])
        with self.assertRaises(ValueError):
            compare_data(self.tables[80:120], self.tables[120:160],
                         rows[2]["relocations"], self.relative, rows[3]["address"])

    def test_child_identities_and_extra_models(self):
        fields = {f["id"]: f for f in self.doc["fields"]}
        self.assertEqual(set(fields), set(range(1, 57)))
        uses = [b for r in self.doc["records"] for b in r["bindings"] if "field_id" in b]
        self.assertEqual(len(uses), 60)
        for b in uses:
            row = fields[b["field_id"]]
            va = int(row["address"], 16)
            self.assertEqual(row["address"], b["target"])
            self.assertEqual(bytes.fromhex(row["object_hex"]), self.native(".data.rel.ro", va, 40))
            for method in row["methods"]:
                dest = int(method["target"], 16)
                self.assertEqual(self.relative[va + method["offset"]], (8, dest))
                self.assertEqual(sha(self.native(".text", dest, method["size"])), method["sha256"])
        failures = {r["start"] for r in self.doc["extra_models"] if r["comparison"] is None}
        self.assertEqual(len(self.doc["extra_models"]), 17)
        self.assertEqual(failures, {
            "0x390d330", "0x390e190", "0x39340c0", "0x393dd50", "0x3d8d980", "0x3d91d30",
            "0x3d92660", "0x458ea60", "0x39094e0", "0x3913600", "0x3d93110",
        })
        for r in self.doc["extra_models"]:
            source = bytes.fromhex(r["source_hex"])
            self.assertEqual(sha(source), r["source_body_sha256"])
            native = self.native(".text", int(r["start"], 16), r["target_size"])
            self.assertEqual(sha(native), r["target_body_sha256"])
            if len(native) == len(source):
                self.assertEqual(compare(source, native, r["relocations"]), r["comparison"])
            else:
                self.assertIsNone(r["comparison"])

    def cross_check(self, registration=None):
        return REPLAY["cross_check"](
            self.doc, self.tables, lambda va, n: self.native(".data.rel.ro", va, n),
            self.relative, self.registration if registration is None else registration,
        )

    def test_existing_descriptor_identities(self):
        self.assertEqual(sha(self.target), REPLAY["SHA"])
        for path, digest in self.doc["inputs"].items():
            self.assertEqual(sha((ROOT / path).read_bytes()), digest, path)
        self.assertEqual(self.cross_check(), [
            ("0x647a628", "TokenInfo", 828, 853, "d_344_8", 1160, 3),
            ("0x6493458", "UserState", 1146, 1251, "n_64_8", 3440, 2),
            ("0x6469d00", "Action75", 324, 338, "d_184_8", 480, 3),
            ("0x6477c00", "Vault", 622, 645, "d_184_8", 480, 3),
            ("0x6484920", "BookOrder", 873, 907, "d_272_8", 840, 3),
            ("0x647a010", "Clearinghouse", 789, 814, "d_1296_8", 160, 3),
        ])

    def test_pinned_layout_inputs(self):
        def read(name):
            return (ROOT / name).read_bytes()

        for path in REPLAY["PINS"]:
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "pinned input"):
                REPLAY["registered"](lambda p: read(p) + (b"x" if p == path else b""))
        key = "research/data-windows.json"
        index = json.loads(read(key))
        index["evidence_sha256"][REPLAY["LAYOUT"] + "model.bin"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "registered digest"):
            REPLAY["registered"](lambda p: json.dumps(index) if p == key else read(p))
        index = json.loads(read(key))
        index["shards"].append("research/data-windows/abci-inlined-root-rows.json")
        with self.assertRaisesRegex(ValueError, "existing descriptor shard"):
            REPLAY["registered"](lambda p: json.dumps(index) if p == key else read(p))

    def test_layout_alias_and_source_controls(self):
        windows, candidates, layouts, blob = self.registration
        vault, action = windows[622], windows[324]
        self.assertEqual(vault["source"], action["source"])
        # The exact same stand-in body cannot authorize a different consumer
        # or a different relocation pointer. Exercise the join after pinning.
        for field, changes, reason in [
            (vault, {"relocations": action["relocations"]}, "candidate identity"),
            (vault["source"], {"offset": 0}, "registered source"),
            (vault["source"], {"body_sha256": "0" * 64}, "registered source"),
            (candidates[645], {"item_align": 4}, "candidate layout"),
            (candidates[645], {"code_references": candidates[338]["code_references"]}, "candidate consumer"),
            (candidates[645], {"relocations": candidates[338]["relocations"]}, "RELATIVE records"),
            (candidates[645], {"visit": candidates[338]["visit"]}, "candidate methods"),
            (candidates[1251], {"relocations": candidates[1251]["relocations"][1:]}, "RELATIVE records"),
            (layouts["d_184_8"]["model_relocations"][0], {"kind": 8}, "object relocation"),
            (layouts["n_64_8"]["model_relocations"][1], {"addend": 8}, "object relocation"),
        ]:
            with self.subTest(reason=reason), patch.dict(field, changes), self.assertRaisesRegex(ValueError, reason):
                self.cross_check()
        with self.assertRaisesRegex(ValueError, "descriptor overlap"):
            self.cross_check((windows + [vault], candidates, layouts, blob))
        bad = bytearray(blob)
        bad[480 + 8] ^= 1
        with self.assertRaisesRegex(ValueError, "native bodies"):
            self.cross_check((windows, candidates, layouts, bad))
