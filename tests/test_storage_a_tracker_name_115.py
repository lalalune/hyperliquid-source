"""Static checks of slot 32, including both independent error paths."""
import importlib.util
import json
import runpy
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3910-a-tracker-name"
spec = importlib.util.spec_from_file_location("tracker_name", P / "rebuild.py")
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


class TrackerName(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = r.v.Image(r.ROOT / "artifacts/node/115/hl-node", target=True)
        cls.report = json.loads((P / "records.json").read_bytes())
        cls.raw = bytes.fromhex((P / "rebuilt.hex").read_text())

    def test_inventory_and_archive(self):
        r.replay(self.img, self.report, self.raw)
        live = json.loads(r.SHARD.read_bytes())
        self.assertEqual({w["start"] for w in live["windows"] if w["component"] == "abci"}, {0x14ceaa0, 0x14ceac0})
        # Both moved to abci after this packet was built: RE-009-i3910-disputed-owners.
        restore = runpy.run_path(str(P.parent / "RE-001-node115-function-owners/moved.py"))["restore"]
        self.assertEqual(unshared(r.shard(self.report), P), {**live, "windows": restore(live["windows"])})
        rows = [x for x in self.report["records"] if x["credited"]]
        self.assertEqual([(x["start"], x["end"] - x["start"], len(x["relocations"]))
                          for x in rows], [(0x141B610, 35, 1), (0x141A8C0, 311, 16),
                                          (0x14CEAA0, 27, 0), (0x14CEAC0, 19, 0)])
        self.assertEqual([x["start"] for x in rows if x["comparison"]["raw_equal"]],
                         [r.CREATE, r.MARK])
        pins = json.loads((r.ROOT / "research/byte-windows.json").read_bytes())
        self.assertIn(str(r.SHARD.relative_to(r.ROOT)), pins["shards"])
        for path in [P / "records.json", P / "rebuilt.hex"]:
            self.assertEqual(r.v.sha(path.read_bytes()),
                             pins["evidence_sha256"][str(path.relative_to(r.ROOT))])

    def test_one_bit_in_every_instruction_and_displacement(self):
        for row in self.report["records"]:
            n, pos = row["end"] - row["start"], row["source_offset"]
            body = bytearray(self.img.read(".text", row["start"], n))
            for i in range(n):
                body[i] ^= 1
                with self.assertRaises(ValueError):
                    r.verify(self.img, row, self.raw[pos:pos+n], body)
                body[i] ^= 1

    def test_wrong_table_or_pointee(self):
        for slot in (0x644B6B8 + 24, 0x643DF10 + 24, 0x643DF88 + 32, 0x64DF4F8):
            with patch.dict(self.img.got, {slot: r.WRITER}), self.assertRaises(ValueError):
                r.trace(self.img)
        for slot in (0x64DF4A8, 0x64DF4B0, 0x64DF4B8, 0x64DF4C0):
            with patch.dict(self.img.got, {slot: r.MARK}), self.assertRaises(ValueError):
                r.replay(self.img, self.report, self.raw)

    def test_wrong_diagnostic_or_cleanup(self):
        read = self.img.read
        for address in (0x44A79D, self.img.frames[r.WRITER]["lsda"]):
            def altered(section, va, length):
                buf = read(section, va, length)
                if va == address and length > 4:
                    return buf[:-1] + bytes([buf[-1] ^ 1])
                return buf
            with patch.object(self.img, "read", altered), self.assertRaises(ValueError):
                r.replay(self.img, self.report, self.raw)
