"""Static bindings and relocation-negative controls for storage root scalars."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3910-a-root-scalars"
spec = importlib.util.spec_from_file_location("scalar_owners", PACKET / "replay_owners.py")
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)
r = live.r


class ScalarVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = live.load_registry(r.ROOT)
        cls.target = r.v.Image(r.ROOT / "artifacts/node/115/hl-node", target=True)
        cls.report = json.loads((PACKET / "records.json").read_bytes())
        cls.rows = cls.report["records"]
        cls.excerpts = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def bodies(self, row):
        length = row["end"] - row["start"]
        if row["credited"]:
            pos = row["source_offset"]
            src = self.excerpts[pos:pos + length]
        else:
            src = bytes.fromhex(row["source_hex"])
        return src, self.target.read(".text", row["start"], length)

    def test_scoped_bindings(self):
        for path, digest in self.report["inputs"].items():
            self.assertEqual(r.v.sha((r.ROOT / path).read_bytes()), digest, path)
        self.assertEqual(self.report["target_sha256"], r.v.SHA)
        self.assertEqual(len(self.excerpts), 944)
        matches = live.verify_owners(self.target, self.rows, self.registry)
        self.assertEqual([(hex(start), len(record["references"]), pair["raw_equal_bytes"],
                           pair["equal_non_relocation_bytes"]) for start, _, record, pair in matches],
                         [("0x1419900", 12, 160, 140), ("0x14199b0", 36, 157, 137),
                          ("0x1419d40", 17, 154, 139)])
        self.assertEqual([x["start"] for x in self.rows if x["credited"]],
                         [0x1419900, 0x14199B0, 0x1419D40, 0x141ADB0])
        dispatch = json.loads(r.DISPATCH.read_bytes())["rows"]
        for row in self.rows:
            src, native = self.bodies(row)
            self.assertEqual(r.v.sha(native), row["target_body_sha256"])
            self.assertEqual(r.verify(self.target, row, src, native), row["comparison"])
            slots = [item["slot"] for item in dispatch
                     if self.target.got[item["table"] + 24] == row["start"]]
            self.assertEqual(row["slots"], slots)

    def test_owner_substitution_rejected(self):
        # Exercise the full registry above. Mutate only the four relevant entries here.
        windows = [w for w in self.registry["windows"] if w["target"] == "node115"
                   and w["start"] in (*live.VISITORS, 0x141ADB0)]
        registry = {**self.registry, "windows": windows}
        for start in live.VISITORS:
            owner, = [w for w in windows if w["target"] == "node115" and w["start"] == start]
            for key, value in (("id", "other"), ("component", "storage"), ("end", owner["end"] - 1),
                               ("relocations", owner["prior_candidate"]["relocations"]),
                               ("source", {**owner["source"], "offset": owner["source"]["offset"] + 1}),
                               ("target_body_sha256", "0" * 64)):
                with self.subTest(start=hex(start), key=key), patch.dict(owner, {key: value}):
                    with self.assertRaises(ValueError):
                        live.verify_owners(self.target, self.rows, registry)
            for changed in (windows + [owner], [w for w in windows if w is not owner]):
                with self.subTest(start=hex(start)), self.assertRaisesRegex(ValueError, "owner count"):
                    live.verify_owners(self.target, self.rows, {**registry, "windows": changed})
            wave = owner["prior_candidate"]
            for previous in (wave, wave["prior_candidate"]):
                for key, value in (("component", "storage"), ("target_body_sha256", "1" * 64),
                                   ("source", {**previous["source"], "offset": previous["source"]["offset"] + 1}),
                                   ("relocations", {**previous["relocations"], "pointer": ["records", 0, "relocations"]})):
                    with self.subTest(start=hex(start), previous=key), patch.dict(previous, {key: value}):
                        with self.assertRaises(ValueError):
                            live.verify_owners(self.target, self.rows, registry)
            pointer = next(addr for addr, dest in self.target.got.items() if dest == start)
            with patch.dict(self.target.got, {pointer: 0}), self.assertRaisesRegex(ValueError, "ABCI references"):
                live.verify_owners(self.target, self.rows, registry)
            row, = [row for row in self.rows if row["start"] == start]
            for field in row["relocations"]:
                with self.subTest(start=hex(start), field=field["offset"]), patch.dict(field, {"target_address": 0}):
                    with self.assertRaisesRegex(ValueError, "ABCI reference"):
                        live.verify_owners(self.target, self.rows, registry)
        writer, = [w for w in windows if w["start"] == 0x141ADB0]
        with patch.dict(writer, {"dependency": "other"}), self.assertRaisesRegex(ValueError, "storage writer"):
            live.verify_owners(self.target, self.rows, registry)
        for owner, key, value in ((writer, "end", writer["end"] - 1),
                                  (writer, "relocations", writer["prior_candidate"]["relocations"]),
                                  (writer["prior_candidate"], "dependency", "other"),
                                  (writer["source"], "offset", writer["source"]["offset"] + 1)):
            with self.subTest(writer=key), patch.dict(owner, {key: value}):
                with self.assertRaisesRegex(ValueError, "storage writer"):
                    live.verify_owners(self.target, self.rows, registry)
        for packet in (live.PLACEMENT, live.WAVE, live.SCALARS):
            for name in ("placed.bin", "comparison.json"):
                with patch.dict(registry["evidence_sha256"], {packet + "/" + name: "0" * 64}):
                    with self.assertRaisesRegex(ValueError, "owner evidence"):
                        live.verify_owners(self.target, self.rows, registry)
        for name in ("bodies.bin", "records.json"):
            with patch.dict(registry["evidence_sha256"], {live.ABCI + "/" + name: "0" * 64}):
                with self.assertRaisesRegex(ValueError, "owner evidence"):
                    live.verify_owners(self.target, self.rows, registry)

    def test_corrupt_each_operand_and_instruction(self):
        for row in self.rows:
            src, native = self.bodies(row)
            for i in range(len(native)):
                altered = bytearray(native)
                altered[i] ^= 1
                with self.assertRaises(ValueError):
                    r.verify(self.target, row, src, altered)

    def test_wrong_got_pointee_and_literal(self):
        for index, slot in [(0, 0x64DF4A8), (1, 0x64DF4B0), (2, 0x64DF4B8),
                            (3, 0x64DF510), (3, 0x64DF578)]:
            row = self.rows[index]
            with patch.dict(self.target.got, {slot: 0x141AB00}), self.assertRaises(ValueError):
                r.verify(self.target, row, *self.bodies(row))
        read = self.target.read
        for index, address in [(0, 0x44A79D), (3, 0x45010D), (3, 0x64C34D8), (3, 0x64C3968)]:
            def damaged(section, va, length):
                data = read(section, va, length)
                if address == va:
                    return data[:-1] + bytes([data[-1] ^ 1])
                return data
            row = self.rows[index]
            with patch.object(self.target, "read", damaged), self.assertRaises(ValueError):
                r.verify(self.target, row, *self.bodies(row))
