# SPDX-License-Identifier: MIT
"""The full observer, its compiler operands and #115 unwind."""
import copy
import hashlib
import importlib.util
import json
import struct
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-timed-ema"
SPEC = importlib.util.spec_from_file_location("timed_ema", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
import unwind_registry as ur



def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries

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
        placed_path = "research/work-items/RE-008-i3926-ema-observe"
        prior = window["prior_candidate"]
        self.assertEqual(prior["unwind"], window["unwind"])
        self.assertEqual(window["source"], {
            "path": placed_path + "/linked.bin", "encoding": "binary", "offset": 0,
            "length": 846, "body_sha256": v.sha(self.target.body),
        })
        self.assertIsNone(window["relocations"])
        self.assertEqual(window["evidence"], placed_path + "/records.json")
        for name in ("object.bin", "linked.bin", "records.json"):
            key = placed_path + "/" + name
            self.assertEqual(index["evidence_sha256"][key], v.sha((ROOT / key).read_bytes()))
        self.assertEqual(prior["source"], {
            "path": path + "/bodies.bin", "encoding": "binary", "offset": 0,
            "length": 846, "body_sha256": self.record["body_sha256"],
        })
        self.assertEqual(prior["relocations"], {"path": path + "/records.json", "pointer": ["fields"]})
        for name in ("bodies.bin", "records.json"):
            self.assertEqual(index["evidence_sha256"][path + "/" + name], v.sha((PACKET / name).read_bytes()))
        self.assertTrue(ur.validate_unwind_record(window["unwind"], v.START, self.target.elf))

    def test_two_builds_share_one_placement(self):
        other = PACKET.parent / "RE-008-i3926-ema-observe"
        placed = json.loads((other / "records.json").read_bytes())
        raw = self.code[:v.END - v.START]
        self.assertEqual(raw, (other / "object.bin").read_bytes())
        self.assertEqual(self.record["unwind"], {
            k: value for k, value in placed["frame"].items() if k != "start"
        })
        self.assertEqual(len(self.record["fields"]), 16)
        result = bytearray(raw)
        for source, binding in zip(self.record["fields"], placed["fields"], strict=True):
            for key in ("offset", "kind", "addend"):
                self.assertEqual(source[key], binding[key])
            offset = source["offset"]
            self.assertEqual(result[offset:offset + 4], bytes(4))
            value = int(binding["target"], 16) + source["addend"] - v.START - offset
            struct.pack_into("<i", result, offset, value)
        self.assertEqual(result, (other / "linked.bin").read_bytes())
        self.assertEqual(result, self.target.body)

    def test_assertion_data_extent(self):
        index = json.loads((ROOT / "research/data-windows.json").read_bytes())
        field, = [f for f in self.record["fields"] if f["offset"] == 824]
        code = self.target.body
        self.assertEqual(code[821:824], bytes.fromhex("488d3d"))
        self.assertEqual((field["kind"], field["addend"]), (2, -4))
        address = v.START + 824 + struct.unpack_from("<i", code, 824)[0] - field["addend"]
        self.assertEqual(code[835], 0xBE)
        size = struct.unpack_from("<I", code, 836)[0]
        self.assertEqual((address, size), (0x466DA7, 29))
        window, = [w for w in index["data_windows"] if w["address"] == address]
        self.assertEqual((window["section"], window["component"], window["size"]),
                         (".rodata", "consensus", size))
        self.assertIsNone(window["relocations"])
        raw = bytes.fromhex(field["content"])
        self.assertEqual(raw, self.target.at(address, size))
        self.assertEqual(raw, b"assertion failed: decay <= 1.")
        self.assertEqual(window["evidence"], (PACKET / "records.json").relative_to(ROOT).as_posix())
        path = window["source"]["path"]
        self.assertEqual((ROOT / path).read_bytes(), raw)
        self.assertEqual(window["target_body_sha256"], v.sha(raw))
        for key in (window["evidence"], path):
            self.assertEqual(index["evidence_sha256"][key], v.sha((ROOT / key).read_bytes()))

    def test_ema_observe_manifest_pins_every_packet_file(self):
        packet = ROOT / "research/work-items/RE-008-i3926-ema-observe"
        entries = manifest_entries((packet / "MANIFEST.sha256").read_text())
        files = {q.relative_to(packet).as_posix() for q in packet.rglob("*")
                 if q.is_file() and q.name != "MANIFEST.sha256"
                 and "__pycache__" not in q.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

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
