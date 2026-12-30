"""Unit tests and negative corruption controls for RE-010-node115-timed-recording-account-wrappers-wave1."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-node115-timed-recording-account-wrappers-wave1"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import x86_115 as X  # noqa: E402


def load_verify():
    spec = importlib.util.spec_from_file_location("tr_aw1_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TimedRecordingAccountWrappersWave1Test(unittest.TestCase):
    def test_manifest_and_fresh_rebuild_match(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-timed-recording-account-wrappers-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            expected_hex, rel_name = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel_name).read_bytes()).hexdigest()
            self.assertEqual(actual, expected_hex, f"manifest mismatch for {rel_name}")

        mod = load_verify()
        img = X.load_image()
        blob, doc, _ = mod.build_all(img)
        self.assertEqual((PACKET / "rebuilt.hex").read_text(), blob.hex() + "\n")
        mod.verify_report((PACKET / "records.json").read_bytes(), doc)
        self.assertEqual(len(doc["records"]), 52)
        self.assertEqual(sum(r["size"] for r in doc["records"]), 102748)

    def test_relocation_suffix_mapping(self) -> None:
        mod = load_verify()
        archived = (PACKET / "records.json").read_bytes()
        fresh = json.loads(archived)
        self.assertEqual(mod.verify_report(archived, fresh), {})
        fields = [rel for row in fresh["records"] for rel in row["relocations"]]
        old = "16127630586317816639"
        new = "10626539269407320459"
        group = [r for r in fields if r["symbol"].endswith(".llvm." + old)]
        self.assertEqual(len(group), 104)
        for rel in group:
            rel["symbol"] = rel["symbol"].removesuffix(old) + new
        self.assertEqual(mod.verify_report(archived, fresh), {old: new})
        self.assertTrue(all(r["symbol"].endswith(new) for r in group))

        def reject(field, key, value):
            original = field[key]
            field[key] = value
            try:
                with self.assertRaises(ValueError):
                    mod.verify_report(archived, fresh)
            finally:
                field[key] = original

        r = group[0]
        reject(r, "symbol", r["symbol"].removesuffix(new) + old)
        reject(r, "symbol", "another_helper.llvm." + new)
        reject(r, "symbol", r["symbol"] + ".1")
        reject(r, "symbol", r["symbol"].removesuffix(new) + str(1 << 64))
        reject(r, "target_va", r["target_va"] + 1)
        reject(r, "offset", r["offset"] + 1)
        reject(r, "addend", 0)
        reject(r, "width", 8)
        reject(fresh["records"][0], "symbol", "wrong_wrapper.llvm." + new)
        for rel in group:
            rel["symbol"] = rel["symbol"].removesuffix(new) + "7858585649275580724"
        with self.assertRaisesRegex(ValueError, "colliding"):
            mod.verify_report(archived, fresh)

    def test_negative_corruption_controls_rejected(self) -> None:
        mod = load_verify()
        img = X.load_image()
        entries = mod.load_entries()
        doc = json.loads((PACKET / "records.json").read_text())
        rebuilt = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())

        r0 = doc["records"][0]
        body0 = bytearray(rebuilt[r0["source_offset"]:r0["source_offset"] + r0["source_length"]])
        ent0 = entries[(r0["copy"], r0["index"])]

        # Control 1: flip a non-relocation byte -> must fail.
        bad_body = bytearray(body0)
        bad_body[0] ^= 0x01
        with self.assertRaises(ValueError):
            mod.verify_wrapper(img, r0["copy"], r0["root_template"], r0["index"], ent0, r0["symbol"],
                               bytes(bad_body), r0["relocations"], r0["sink_va"])

        # Control 2: swap expected handler VA with another action's handler -> must fail (Rule H non-interchangeability).
        with self.assertRaises(ValueError):
            mod.verify_wrapper(img, r0["copy"], r0["root_template"], r0["index"], ent0, r0["symbol"],
                               bytes(body0), r0["relocations"], r0["sink_va"] ^ 0x10)

        # Control 3: cross-copy check2 mismatch (comparing timed body against recording wrapper) -> must fail.
        rec_ent0 = entries[("recording", r0["index"])]
        with self.assertRaises(ValueError):
            mod.verify_wrapper(img, "timed", r0["root_template"], r0["index"], rec_ent0, r0["symbol"],
                               bytes(body0), r0["relocations"], r0["sink_va"])

    def test_windows_registered_and_pinned(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            self.assertIn(r["id"], by_id, f"missing registered window {r['id']}")
            w = by_id[r["id"]]
            self.assertEqual(w["start"], r["start"])
            self.assertEqual(w["end"], r["end"])


if __name__ == "__main__":
    unittest.main()
