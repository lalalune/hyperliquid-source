"""Full constructor, settings ownership and cleanup controls for #3906."""
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-log-handle"
SHARD = ROOT / "research/byte-windows/foundation-log-handle.json"


def flip(data, i):
    buf = bytearray(data)
    buf[i] ^= 1
    return buf


class LogHandle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ver = runpy.run_path(str(PACKET / "verify.py"))
        cls.trace = runpy.run_path(str(PACKET / "trace_log.py"))
        cls.im = cls.ver["load_image"]()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.raw = (PACKET / "bodies.bin").read_bytes()
        cls.target = cls.ver["read"](cls.im, 0x15A6510, 356)
        cls.masks = cls.doc["relocations"]
        cls.sites = cls.ver["parse_lsda"](cls.im.blob, cls.ver["sections"](cls.im.blob),
                                          dict(start=0x15A6510, end=0x15A6674,
                                               lsda=cls.doc["unwind"]["address"]))

    def test_provenance_and_single_new_window(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['../../../src/node115-base/src/log_settings.rs', 'Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'driver.rs', 'offline.log', 'records.json', 'rejected.json', 'table.bin', 'trace_log.py', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            sha, file = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / file).read_bytes()).hexdigest(), sha)
        w, = json.loads(SHARD.read_bytes())["windows"]
        w = w.get("prior_candidate") or w
        self.assertEqual((w["start"], w["end"]), self.im.exact_fde(0x15A6510))
        self.assertEqual((w["component"], w["target"]), ("foundation", "node115"))
        self.assertEqual(w["source"]["body_sha256"], self.ver["digest"](self.raw))
        self.assertEqual(w["target_body_sha256"], self.ver["digest"](self.target))
        self.assertEqual(w["relocations"]["pointer"], ["relocations"])
        self.assertEqual(ROOT / w["relocations"]["path"], PACKET / "records.json")
        self.assertEqual(self.doc["target_sha256"], self.ver["SHA256"])
        self.assertEqual(self.doc["target_hex"], self.target.hex())
        self.assertEqual(self.doc["callers"], self.ver["callers"](self.im))
        self.assertEqual(self.doc["rejected"], self.ver["negative"](self.target))

    def test_reject_all_corrupt_bytes_and_field_changes(self):
        check = self.ver["check_code"]
        self.assertEqual(check(self.raw, self.target, self.masks), self.doc["comparison"])
        for i in range(356):
            with self.assertRaises(ValueError):
                check(self.raw, flip(self.target, i), self.masks)
            with self.assertRaises(ValueError):
                check(flip(self.raw, i), self.target, self.masks)
        for i in range(17):
            for key in ("offset", "kind", "addend"):
                masks = [dict(m) for m in self.masks]
                masks[i][key] += 1
                with self.assertRaisesRegex(ValueError, "operand"):
                    check(self.raw, self.target, masks)

    def test_replace_prior_table_without_changing_the_mask(self):
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        row, = [w for w in registry["windows"] if w["id"] == "node115-i3929-hse2-1553530"]
        if "agy-foundation-relocation-fields" in str(row.get("evidence", "")) and isinstance(row.get("prior_candidate"), dict):
            row = row["prior_candidate"]
        old = row["prior_candidate"]
        self.assertEqual(old["id"], row["id"])
        self.assertEqual(old["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual(old["relocations"]["pointer"], ["records", 17, "relocations"])
        self.assertEqual(old["source"]["body_sha256"], self.doc["prior_table"]["source_body_sha256"])
        self.assertEqual(row["relocations"]["pointer"], ["bindings", 13, "cleanup", "relocations"])
        cleanup = self.doc["bindings"][13]["cleanup"]
        data = (ROOT / row["source"]["path"]).read_bytes()
        self.assertEqual(self.ver["digest"](data), row["source"]["body_sha256"])
        self.assertEqual(data.hex(), cleanup["source_hex"])
        self.assertEqual(self.ver["prior_table"](self.im, cleanup), self.doc["prior_table"])
        self.assertEqual(cleanup["comparison"]["raw_equal_bytes"], 266)
        with self.assertRaisesRegex(ValueError, "keep old mask"):
            self.ver["prior_table"](self.im, dict(cleanup, relocations=[]))

    def test_cleanup_and_error_callees(self):
        rows = [r.get("cleanup") or r.get("formatter") for r in self.doc["bindings"]]
        self.assertEqual({r["address"] for r in rows if r}, {0x1553530, 0x15AC260, 0x15AE5B0})
        for r in filter(None, rows):
            start, end = self.im.exact_fde(r["address"])
            linked = self.ver["read"](self.im, start, end-start)
            raw = bytes.fromhex(r["source_hex"])
            self.assertEqual(self.ver["compare"](raw, linked, r["relocations"]), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            self.assertEqual([self.ver["destination"](start, linked, field)
                              for field in r["relocations"]], r["destinations"])

    def test_landing_pads_and_all_filename_states(self):
        table = self.doc["unwind"]
        self.assertEqual(self.ver["read"](self.im, table["address"], 48).hex(), table["bytes"])
        self.assertEqual(table["regions"], self.ver["REGIONS"])
        actual = self.trace["exercise"](self.im, self.sites)
        self.assertEqual(actual, self.doc["behavior"])
        self.assertEqual((actual["cases"], actual["steps"], actual["distinct"]), (351, 28134, 163))

    def test_wrong_flag_and_wrong_cleanup(self):
        # Change throttle's displacement to the opposite stdout flag.
        op = self.trace["Open"](self.im, self.sites, {0x15A655F: 0x4D})
        with self.assertRaisesRegex(ValueError, "throttle"):
            op.case(True, (17, 0, 17), "ok")
        # Redirect a registration error to the settings-only landing pad.
        sites = [dict(s) for s in self.sites]
        sites[3]["landing"] = 0x15A6661
        op = self.trace["Open"](self.im, sites)
        with self.assertRaisesRegex(ValueError, "unwind order"):
            op.case(True, (17, 0, 17), "err")


if __name__ == "__main__":
    unittest.main()
