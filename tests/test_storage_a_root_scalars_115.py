"""Static bindings and relocation-negative controls for storage root scalars."""
import importlib.util
import json
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3910-a-root-scalars"
spec = importlib.util.spec_from_file_location("root_scalars", PACKET / "verify_scalars.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


ROOT_DIR = Path(__file__).resolve().parents[1]


def registered_elsewhere(packet):
    """(start, end, target body) of windows another packet registered."""
    sys.path.insert(0, str(ROOT_DIR / "tools"))
    from byte_progress import load_registry
    own = str(packet.relative_to(ROOT_DIR)) + "/"
    return {(w["start"], w["end"], w.get("target_body_sha256")) for w in load_registry(ROOT_DIR)["windows"]
            if not str(w.get("evidence", "")).startswith(own)}


def unshared(shard, packet):
    """The packet's shard without windows whose exact extent and body another packet registered
    first (RE-009-node115-abci-low-root-writers holds several of these root writers)."""
    elsewhere = registered_elsewhere(packet)
    return dict(shard, windows=[w for w in shard["windows"]
                                if (w["start"], w["end"], w["target_body_sha256"]) not in elsewhere])


class ScalarVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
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
        self.assertEqual(unshared(r.shard(self.rows), PACKET), json.loads(r.SHARD.read_bytes()))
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
