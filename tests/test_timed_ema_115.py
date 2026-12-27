# SPDX-License-Identifier: MIT
"""The full observer, its compiler operands and #115 unwind."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-timed-ema"
SPEC = importlib.util.spec_from_file_location("timed_ema", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
import unwind_registry as ur


class TimedEma(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.Target()
        cls.code = (PACKET / "bodies.bin").read_bytes()
        cls.record = json.loads((PACKET / "records.json").read_text())

    def test_replay_and_mutations(self):
        got = v.check(self.target, self.code, self.record)
        self.assertEqual((got["bytes"], got["raw_equal_bytes"], got["equal_non_relocation_bytes"]),
                         (846, 789, 782))
        v.controls(self.target, self.code, self.record)

    def test_chrono_call_must_bind_the_same_helper(self):
        doc = copy.deepcopy(self.record)
        doc["helpers"][1]["symbol"] = doc["helpers"][0]["symbol"]
        with self.assertRaisesRegex(ValueError, "calendar identity"):
            v.check(self.target, self.code, doc)

    def test_calendar_interior_pointers_share_one_definition(self):
        doc = copy.deepcopy(self.record)
        next(f for f in doc["fields"] if f["offset"] == 0x111)["symbol"] += ".other"
        with self.assertRaisesRegex(ValueError, "repeated data symbol"):
            v.check(self.target, self.code, doc)

    def test_location_is_bound_beyond_the_assertion_text(self):
        doc = copy.deepcopy(self.record)
        next(f for f in doc["fields"] if f["offset"] == 0x33F)["file"] = "base/src/ema_trackex.rs"
        with self.assertRaisesRegex(ValueError, "location path"):
            v.check(self.target, self.code, doc)

    def test_registered_extent_and_unwind(self):
        path = PACKET.relative_to(ROOT).as_posix()
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertEqual(index["shards"].count(path + "/windows.json"), 1)
        window, = json.loads((PACKET / "windows.json").read_text())["windows"]
        self.assertEqual((window["start"], window["end"]), (v.START, v.END))
        self.assertEqual(window["target_body_sha256"], v.sha(self.target.body))
        self.assertEqual(window["source"], {
            "path": path + "/bodies.bin", "encoding": "binary", "offset": 0,
            "length": 846, "body_sha256": self.record["body_sha256"],
        })
        self.assertEqual(window["relocations"], {"path": path + "/records.json", "pointer": ["fields"]})
        for name in ("bodies.bin", "records.json"):
            self.assertEqual(index["evidence_sha256"][path + "/" + name], v.sha((PACKET / name).read_bytes()))
        self.assertTrue(ur.validate_unwind_record(window["unwind"], v.START, self.target.elf))

    def test_packet_hashes_cover_every_input_once(self):
        files = ("Cargo.lock", "Cargo.toml", "README.md", "base/Cargo.toml",
                 "base/src/ema_tracker.rs", "base/src/lib.rs", "bodies.bin", "cons/Cargo.toml",
                 "cons/src/ema.rs", "cons/src/lib.rs", "offline.log", "records.json",
                 "src/main.rs", "tests/gates.rs", "typed.log", "verify.py", "windows.json")
        expected = [f"{hashlib.sha256((PACKET / f).read_bytes()).hexdigest()}  "
                    f"{(PACKET / f).relative_to(ROOT).as_posix()}" for f in sorted(files)]
        self.assertEqual((PACKET / "MANIFEST.sha256").read_text().splitlines(), expected)


if __name__ == "__main__":
    unittest.main()
