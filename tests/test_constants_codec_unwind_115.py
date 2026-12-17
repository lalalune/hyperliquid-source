"""Issue #3909. Check each link against its original compiler output and node #115."""
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-015-node115-constants-codec-unwind"
V = runpy.run_path(str(HERE / "verify.py"))


class CodecUnwind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE / "linked-unwind.json").read_bytes())
        cls.image = V["ELF"]["ELF"].read_bytes()
        cls.frames, _, cls.links = V["ELF"]["index"](cls.image)

    def read(self, va, length):
        return V["PAIR"]["read_va"](self.image, va, length)

    def test_tables_and_corruption(self):
        tables = self.report["tables"]
        self.assertEqual(len(tables), 7)
        for key, row in tables.items():
            base = int(key, 16)
            names = [name.encode() for name in row["names"]]
            self.assertIn(names, [V["CODEC"]["CHAIN_NAMES"], V["CODEC"]["SPOT_MARK_NAMES"]])
            storage = b"".join(struct.pack("<QQ", 0, len(name)) for name in names)
            self.assertEqual(V["digest"](storage), row["sha256"])
            def check(links):
                return V["descriptors"](storage, names, base, self.read, links)
            self.assertEqual(check(self.links), row["pointers"])
            for i, pointer in enumerate(row["pointers"]):
                with self.assertRaisesRegex(ValueError, "variant spelling"):
                    check({**self.links, base+16*i: pointer+1})
            with self.assertRaisesRegex(ValueError, "descriptor length"):
                check({**self.links, base+8: base})

    def test_prior_candidates_and_unwind(self):
        self.assertEqual(self.report["sha256"], V["ELF"]["SHA"])
        placed = json.loads((V["BASE"] / "linked-comparison.json").read_bytes())
        rows = {r["start"]: r for r in placed["records"] if r["start"] not in V["VISITORS"]}
        self.assertEqual([r["start"] for r in self.report["records"]], sorted(rows))
        registry = V["REGISTRY"](ROOT)
        windows = {w["start"]: w for w in registry["windows"]
                   if w["component"] == "constants" or w["id"].startswith("node115-fp-spot-mark-rmp-")}
        total = before = count = lsda = 0
        for result in self.report["records"]:
            va, end = result["start"], result["end"]
            row, w, frame = rows[va], windows[va], self.frames[va]
            self.assertEqual((end, row["end"], w["end"]), (frame["end"],)*3)
            self.assertEqual(w["id"], row["id"])
            self.assertIsNone(w["relocations"])
            src = w["prior_candidate"]["source"]
            raw = (ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"]+end-va]
            self.assertEqual(V["digest"](raw), row["raw_compiled_sha256"])
            target = self.read(va, end-va)
            self.assertEqual(V["digest"](target), w["source"]["body_sha256"])
            fields = V["field_list"](row)
            rels = [(o, k, a) for o, k, a, _ in fields]
            plan = {o: (k, a, d) for o, k, a, d in fields}
            link = V["CFI"]["link"]
            self.assertEqual(link(va, raw, rels, plan), target)
            for o, k, a, d in fields:
                self.assertNotEqual(link(va, raw, rels, {**plan, o: (k, a, d+8)}), target)
                bad = bytearray(raw)
                bad[o] ^= 1
                with self.assertRaisesRegex(ValueError, "invalid field"):
                    link(va, bad, rels, plan)
            u = result["unwind"]
            for key, expected in [("fde", u["linked_fde_sha256"]), ("cie", u["cie_sha256"])]:
                start = frame[key]
                length, = struct.unpack("<I", self.read(start, 4))
                self.assertEqual(V["digest"](self.read(start, length+4)), expected)
            self.assertEqual(u["linked_fde_sha256"], u["target_fde_sha256"])
            self.assertEqual(u["extra_target_nops"], 0)
            self.assertEqual(result["fields"], len(fields))
            self.assertEqual(result["before"], sum(a == b for a, b in zip(raw, target)))
            count += len(fields)
            total += end-va
            before += result["before"]
            lsda += u["lsda_bytes"]
        self.assertEqual((len(rows), before, total, count, lsda), (26, 7187, 7681, 131, 120))
