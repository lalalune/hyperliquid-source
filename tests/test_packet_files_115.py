"""Later registrations may change registry files, but not the older comparison."""
import copy
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import packet_files

SHARD = "research/byte-windows/foundation-arc-stores.json"
PACKET = "research/work-items/RE-001-i3906-arc-stores"


def compact(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


class PacketFiles(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(ROOT)
        rows = json.loads(Path(SHARD).read_bytes())["windows"]
        row = next(r for r in rows if r["start"] == 0x5ab1c00)
        while not row["evidence"].startswith(PACKET + "/"):
            row = row["prior_candidate"]
        self.old = {k: v for k, v in row.items() if k != "prior_candidate"}
        # The same function's complete #115 bytes, as a fully placed rebuild has them.
        self.new = copy.deepcopy(self.old)
        self.new.update(relocations=None, prior_candidate=self.old,
                        source={"path": "work/t/placed.bin", "encoding": "binary", "offset": 0,
                                "length": 221, "body_sha256": self.old["target_body_sha256"]})
        packet_files._cache["work/t/placed.bin"] = packet_files._target(self.old)
        self.addCleanup(packet_files._cache.pop, "work/t/placed.bin")

    def test_the_old_row_still_compares_as_recorded(self):
        result = packet_files.measure(self.old)
        self.assertEqual((result["bytes"], result["raw_equal_bytes"],
                          result["equal_non_relocation_bytes"]), (221, 202, 197))
        self.assertTrue(result["relocation_qualified"])

    def test_a_better_row_and_an_owner_correction_are_accepted(self):
        self.assertTrue(packet_files.kept(self.old, self.old))
        self.assertTrue(packet_files.kept(self.new, self.old))
        self.new["component"] = "abci"
        self.assertTrue(packet_files.kept(self.new, self.old))

    def test_a_worse_row_is_refused(self):
        body = bytearray(packet_files._cache["work/t/placed.bin"])
        body[0] ^= 1  # outside every relocation field
        packet_files._cache["work/t/placed.bin"] = bytes(body)
        self.new["source"]["body_sha256"] = packet_files.digest(bytes(body))
        with self.assertRaisesRegex(ValueError, "worse than the comparison it replaced"):
            packet_files.kept(self.new, self.old)
        with self.assertRaisesRegex(ValueError, "not an aligned comparison"):
            packet_files.kept({**self.new, "comparison_mode": "extent-mismatch"}, self.old)

    def test_the_live_row_is_judged_and_not_a_row_between(self):
        full = {k: v for k, v in self.new.items() if k != "prior_candidate"}
        history = {**self.old, "prior_candidate": {**full, "prior_candidate": self.old}}
        # A complete live row above old < complete < old: only the middle was ever worse.
        self.assertTrue(packet_files.kept({**self.new, "prior_candidate": history}, self.old))
        # The same dip with the weaker row live is a real loss.
        with self.assertRaisesRegex(ValueError, "worse than the comparison it replaced"):
            packet_files.kept({**history, "evidence": "later.json"}, self.old)

    def test_a_partial_row_gives_way_only_to_a_complete_match(self):
        partial = {**self.old, "comparison_mode": "extent-mismatch"}
        self.new["prior_candidate"] = partial
        self.assertEqual(packet_files.previous(self.new), partial)
        with self.assertRaisesRegex(ValueError, "not an aligned comparison"):
            packet_files.previous({**self.new, "comparison_mode": "extent-mismatch"})
        body = bytearray(packet_files._cache["work/t/placed.bin"])
        body[0] ^= 1  # outside every relocation field
        packet_files._cache["work/t/placed.bin"] = bytes(body)
        self.new["source"]["body_sha256"] = packet_files.digest(bytes(body))
        with self.assertRaisesRegex(ValueError, "replaced by a body that differs"):
            packet_files.previous(self.new)

    def test_lost_or_altered_history_is_refused(self):
        self.assertFalse(packet_files.kept(
            {k: v for k, v in self.new.items() if k != "prior_candidate"}, self.old))
        for change in ({"end": self.old["end"] - 1}, {"target_body_sha256": "0" * 64}):
            changed = {**self.new, "prior_candidate": {**self.old, **change}}
            with self.assertRaisesRegex(ValueError, "differs from the older comparison"):
                packet_files.kept(changed, self.old)
        changed = {**self.new, "prior_candidate": {**self.old, "evidence": "other.json"}}
        self.assertFalse(packet_files.kept(changed, self.old))
        self.new["evidence"] = "research/work-items/later/records.json"
        name = PACKET.rsplit("/", 1)[1]
        self.assertEqual(packet_files.packet_row(self.new, name), self.old)
        with self.assertRaisesRegex(ValueError, "the older comparison is gone"):
            packet_files.packet_row(self.new, "RE-001-another-packet")

    def test_files(self):
        generated = compact({"schema_version": 1, "windows": [self.old]})
        self.assertTrue(packet_files.unchanged(SHARD, generated))
        # Its row in another shard is found as well; an unknown row is not.
        elsewhere = "research/byte-windows/abci-p01.json"
        self.assertTrue(packet_files.unchanged(elsewhere, generated))
        gone = {**self.old, "id": "node115-not-registered"}
        self.assertFalse(packet_files.unchanged(
            SHARD, compact({"schema_version": 1, "windows": [gone]})))
        index = json.loads(Path(packet_files.INDEX).read_bytes())
        for layout in (compact(index), json.dumps(index, indent=2).encode()):
            self.assertTrue(packet_files.unchanged(packet_files.INDEX, layout))
        index["evidence_sha256"][PACKET + "/bodies.bin"] = "0" * 64
        self.assertFalse(packet_files.unchanged(packet_files.INDEX, compact(index)))
        bodies = Path(PACKET, "bodies.bin").read_bytes()
        self.assertTrue(packet_files.unchanged(PACKET + "/bodies.bin", bodies))
        self.assertFalse(packet_files.unchanged(PACKET + "/bodies.bin", bodies[:-1] + b"x"))


    def test_a_malformed_shard_is_not_unchanged(self):
        generated = compact({"schema_version": 1, "windows": [self.old]})
        malformed = (b'{"windows": []}', b'{"schema_version": 1}', b'[]',
                     b'{"schema_version": 1, "windows": {}}',
                     b'{"schema_version": 1, "windows": [{"x": 1}]}',
                     b'{"schema_version": 1, "windows": [{"id": ["a"]}]}',
                     b'{"schema_version": 1, "windows": ["a"]}')
        real = Path.read_bytes
        for live in malformed:
            with self.subTest(live=live):
                Path.read_bytes = lambda path, live=live: live
                try:
                    self.assertFalse(packet_files.unchanged(SHARD, generated))
                finally:
                    Path.read_bytes = real
        # A malformed generated shard is not unchanged either.
        self.assertFalse(packet_files.unchanged(SHARD, b'{"schema_version": 1}'))
        self.assertFalse(packet_files.unchanged(SHARD, b'[]'))

    def test_as_registered_ends_at_a_prior_that_is_not_a_row(self):
        name = PACKET.rsplit("/", 1)[1]
        later = {**self.new, "evidence": "research/work-items/later/records.json"}
        for prior in ("evidence", ["evidence"], {"id": self.old["id"]}, None):
            with self.subTest(prior=prior):
                row = {**later, "prior_candidate": prior}
                self.assertEqual(packet_files.as_registered([row], name), [row])
        # The intact history still resolves to the row this packet registered.
        self.assertEqual(packet_files.as_registered([later], name), [self.old])
        # A history that claims this packet but lost its interval is refused.
        broken = {"id": self.old["id"],
                  "prior_candidate": {**self.old, "evidence": PACKET + "/records.json"}}
        with self.assertRaisesRegex(ValueError, "differs from the older comparison"):
            packet_files.as_registered([broken], name)


if __name__ == "__main__":
    unittest.main()
