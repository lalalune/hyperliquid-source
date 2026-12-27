"""Three Vault clones in, three single-key writers out, after review on #115."""
import csv
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-001-i3925-vaults-clone-placement"
spec = importlib.util.spec_from_file_location("vault_clones", HERE / "placement.py")
clones = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clones)


class ClonePlacement(unittest.TestCase):
    def test_placed_objects_and_registry(self):
        blob, report = clones.verify()
        self.assertEqual(blob, (HERE / "placed.bin").read_bytes())
        self.assertEqual(report, json.loads((HERE / "records.json").read_text()))
        rows = {}
        for name in ("fp-vaults", "re-010-node115-exchange-state-clones", "dep-vault-value-clone-51d10d0"):
            table = json.loads((ROOT / f"research/byte-windows/{name}.json").read_text())
            rows.update({hex(w["start"]): w for w in table["windows"]})
        with (HERE / "reviewed.tsv").open() as f:
            moves = list(csv.DictReader(f, delimiter="\t"))
        self.assertEqual(len(moves), 6)
        for m in moves:
            row = rows[m["start"]]
            self.assertEqual(row["end"] - row["start"], int(m["bytes"]))
            if m["proposed"] == "library":
                self.assertEqual((row["component"], row["dependency"]), ("foundation", "vendored-crates"))
            else:
                self.assertEqual(row["component"], "vaults")
                self.assertNotIn("dependency", row)
                self.assertNotIn("relocations", row)
        for r in report["records"]:
            row = rows[r["start"]]
            old = row["prior_candidate"]
            self.assertEqual((old["component"], old["dependency"]), ("foundation", "rust-core"))
            for key in ("start", "end", "id", "target_body_sha256"):
                self.assertEqual(row[key], old[key])
            self.assertEqual(old["source"]["body_sha256"], r["object_sha256"])
            self.assertEqual(row["target_body_sha256"], r["placed_sha256"])
            self.assertEqual(row["source"], dict(path=str((HERE / "placed.bin").relative_to(ROOT)),
                             encoding="binary", offset=r["offset"], length=r["bytes"],
                             body_sha256=r["placed_sha256"]))

    def test_wrong_field_and_wrong_helper(self):
        for va, code, fields, node in clones.sources(None):
            for key, bad in (("kind", 4), ("addend", -3), ("offset", len(code)), ("symbol", "unknown")):
                with self.assertRaises(ValueError):
                    clones.place(va, code, [{**fields[0], key: bad}, *fields[1:]])
            # A legitimate but different GOT symbol still encodes valid x86.
            wrong = [dict(fields[0], symbol="memcpy"), *fields[1:]]
            raw, _ = clones.place(va, code, wrong)
            self.assertNotEqual(raw, node.read(va, len(raw)))
