"""RE-009: offline replay of the six matched #115 db_hub.rs:51 routers."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

ITEMS = ROOT / "research/work-items"
PACKET = ITEMS / "RE-009-node115-storage-shard-router-byte-matches"
STARTS = [0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0, 0x57c6110]


class StorageShardRouterTest(unittest.TestCase):
    def run_verifier(self, script):
        return subprocess.run([sys.executable, "-B", str(script)], cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_replay_and_controls(self):
        result = self.run_verifier(PACKET / "verify_router.py")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("6/6 routers, 6336 bytes, 5562 raw equal, 5484 corruptions rejected",
                      result.stdout)

    def test_registered_windows_use_packet_evidence(self):
        registry = load_registry(ROOT)
        rows = [w for w in registry["windows"] if w["target"] == "node115"
                and any(w["start"] < va + 1056 and va < w["end"] for va in STARTS)]
        self.assertEqual(sorted(w["start"] for w in rows), STARTS)
        wave = ITEMS / "RE-009-i3910-storage-relocations-wave4"
        exact = ITEMS / "RE-009-i3910-shard-placement"
        checked = json.loads((exact / "records.json").read_bytes())
        final_code = (exact / "placed.bin").read_bytes()
        final_records = {r["start"]: r for r in checked["records"]}
        self.assertEqual(hashlib.sha256(final_code).hexdigest(), checked["placed_sha256"])
        for path in (exact / "records.json", exact / "placed.bin",
                     PACKET / "records.json", PACKET / "rebuilt.hex",
                     wave / "comparison.json", wave / "placed.bin"):
            self.assertEqual(registry["evidence_sha256"][str(path.relative_to(ROOT))],
                             hashlib.sha256(path.read_bytes()).hexdigest())

        # Wave 4 placed fourteen operands in each body. Reconstruct those
        # bytes from the original Rust object and its verified destinations.
        records = json.loads((PACKET / "records.json").read_bytes())
        placed = json.loads((wave / "comparison.json").read_bytes())
        self.assertEqual(records["target_sha256"], placed["target_sha256"])
        code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        blob = (wave / "placed.bin").read_bytes()
        self.assertEqual(hashlib.sha256(blob).hexdigest(), placed["placed_sha256"])
        self.assertEqual(checked["target_sha256"], records["target_sha256"])
        for live in rows:
            with self.subTest(window=live["id"]):
                row = live["prior_candidate"]
                for key in ("id", "target", "start", "end", "component", "target_body_sha256"):
                    self.assertEqual(live[key], row[key])
                prior = row["prior_candidate"]
                for key in ("id", "target", "start", "end", "component", "target_body_sha256"):
                    self.assertEqual(prior[key], row[key])
                self.assertEqual((row["end"] - row["start"], row["component"]), (1056, "storage"))
                original = self.bound_record(prior, PACKET / "records.json", records)
                if row.get("relocations") is None:
                    self.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"])
                    current = next(r for r in placed["records"] if r["id"] == row["id"])
                else:
                    current = self.bound_record(row, wave / "comparison.json", placed)
                    self.assertEqual(ROOT / row["source"]["path"], wave / "placed.bin")
                self.assertEqual(current["id"], row["id"])
                self.assertEqual(ROOT / prior["source"]["path"], PACKET / "rebuilt.hex")
                for field in ("path", "offset", "body_sha256"):
                    self.assertEqual(current["prior_source_" + field], prior["source"][field])

                lo = original["source_offset"]
                body = bytearray(code[lo:lo + 1056])
                self.assertEqual(hashlib.sha256(body).hexdigest(), original["source_body_sha256"])
                destinations = {b["offset"]: int(b["destination"], 16) for b in original["bindings"]}
                fields = {r["offset"]: r for r in original["relocations"]}
                self.assertEqual((len(fields), len(current["placed"])), (37, 14))
                for fix in current["placed"]:
                    off = fix["offset"]
                    operand = fields.pop(off)
                    self.assertEqual((fix["kind"], fix["addend"]), (operand["kind"], operand["addend"]))
                    self.assertEqual(int(fix["predicted_va"], 16), destinations[off])
                    disp = destinations[off] - (row["start"] + off) + operand["addend"]
                    self.assertEqual(fix["displacement"], disp)
                    body[off:off + 4] = disp.to_bytes(4, "little", signed=True)
                self.assertEqual(current["relocations"], list(fields.values()))
                lo = current["source_offset"]
                self.assertEqual(body, blob[lo:lo + 1056])
                self.assertEqual(hashlib.sha256(body).hexdigest(), current["source_body_sha256"])

                # The object bindings store effective RIP targets, including BUILD_MODE+24.
                # Place the other 23 fields and require the new full, unmasked equality.
                linked = final_records[live["start"]]
                self.assertEqual(len(fields), 23)
                self.assertEqual(linked["fields"], [list(item) for item in sorted(destinations.items())])
                for off in fields:
                    disp = destinations[off] - (live["start"] + off + 4)
                    body[off:off + 4] = disp.to_bytes(4, "little", signed=True)
                self.assertIsNone(live.get("relocations"))
                self.assertEqual(linked["relocations"], [])
                self.assertEqual(ROOT / live["evidence"], exact / "records.json")
                self.assertEqual(ROOT / live["source"]["path"], exact / "placed.bin")
                self.assertEqual(live["source"]["offset"], linked["source_offset"])
                self.assertEqual(live["source"]["length"], 1056)
                lo = linked["source_offset"]
                self.assertEqual(body, final_code[lo:lo + 1056])
                self.assertEqual(hashlib.sha256(body).hexdigest(), live["target_body_sha256"])
                self.assertEqual(live["source"]["body_sha256"], live["target_body_sha256"])
                self.assertEqual(linked["source_body_sha256"], linked["target_body_sha256"])
                self.assertEqual(linked["target_body_sha256"], live["target_body_sha256"])

    def bound_record(self, row, path, doc):
        ref = row["relocations"]
        self.assertEqual(ROOT / ref["path"], path)
        self.assertEqual(ROOT / row["evidence"], path)
        index = ref["pointer"][1]
        self.assertEqual(ref["pointer"], ["records", index, "relocations"])
        self.assertIn(index, range(len(doc["records"])))
        record = doc["records"][index]
        for key in ("start", "end", "target_body_sha256"):
            self.assertEqual(record[key], row[key])
        for field in ("offset", "body_sha256"):
            self.assertEqual(row["source"][field], record["source_" + field])
        return record

    def test_corrupt_stored_body_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / PACKET.name
            copy.mkdir()
            for peer in ("RE-009-node115-db-router-construction", "RE-009-node115-db-shard-guards"):
                (copy.parent / peer).symlink_to(ITEMS / peer, target_is_directory=True)
            for name in ("verify_router.py", "records.json", "rebuilt.hex"):
                shutil.copy(PACKET / name, copy / name)
            text = (copy / "rebuilt.hex").read_text()
            (copy / "rebuilt.hex").write_text(("0" if text[0] != "0" else "1") + text[1:])
            result = self.run_verifier(copy / "verify_router.py")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("source body", result.stderr)


if __name__ == "__main__":
    unittest.main()
