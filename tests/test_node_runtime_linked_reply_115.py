# SPDX-License-Identifier: MIT
"""RE-012 #3927. Check the retained linked-reply evidence without a toolchain."""
import csv
import json
from pathlib import Path
import runpy
import sys
import unittest

WORK = Path(__file__).resolve().parents[1] / "research/work-items"
PACKET = WORK / "RE-012-i3927-linked-reply"
PREVIOUS = WORK / "RE-012-i3927-gossip-reader-callees"
REPLY = WORK / "RE-012-i3927-rpc-reply"


class LinkedReplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        before = sys.path[:]
        try:
            sys.path.insert(0, str(PACKET))
            cls.check = runpy.run_path(str(PACKET / "verify.py"))
            cls.prior = runpy.run_path(str(REPLY / "verify.py"))
        finally:
            sys.path[:] = before
        cls.body = (PACKET / "reply.bin").read_bytes()
        cls.image = cls.prior["U"].load_target()
        cls.target = cls.image.body(cls.prior["ENTRY"], 1729)
        cls.fields, cls.sizes = cls.prior["decode"](cls.prior["ENTRY"], cls.target)

    def test_linked_caller_and_remaining_gaps(self):
        self.check["manifest"]()
        with (PREVIOUS / "direct.tsv").open() as f:
            previous = [row for row in csv.DictReader(f, delimiter="\t") if row["probe"] == "gossip-rpc"]
        with (PACKET / "functions.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        current = {row["target"]: row for row in rows}
        self.assertEqual((len(previous), len(rows), len(current)), (46, 59, 59))

        def matching(table):
            return {r["target"] for r in table if r["fixed"] != "-" and r["fixed_equal"] == r["fixed"]}

        direct = [current[r["target"]] for r in previous]
        self.assertEqual(len(matching(previous)), 36)
        self.assertEqual(matching(direct), matching(previous) | {"5a5dbc0"})
        self.assertEqual(len(matching(rows)), 48)
        self.assertEqual(sum(len(r["sites"].split(",")) for r in previous), 95)
        for old, new in zip(previous, direct, strict=True):
            sites = [s for s in new["sites"].split(",") if s.startswith(("task+", "drop+"))]
            self.assertEqual(sites, old["sites"].split(","))
        self.assertEqual(current["5a5dbc0"]["sites"], "task+2795")
        for dest in ("5a4c110", "5a8c110", "5a4d200", "5a8e750", "5a59fb0", "5a5dbc0"):
            self.assertIn(dest, matching(rows))
            self.assertEqual(current[dest]["unwind"], "equal")
        for dest in ("5a8eef0", "4e3db10", "4e3fb80"):
            self.assertNotIn(dest, matching(rows))

    def test_fields_and_caller_slot(self):
        entry = self.prior["ENTRY"]
        self.assertEqual(entry, 0x5a5dbc0)
        self.assertEqual(self.image.fdes[entry]["end"], entry + 1729)
        self.assertEqual((len(self.body), len(self.fields), len(self.sizes)), (1729, 19, 410))
        call = 0x5a60a50 + 2795
        slot = call + 4 + int.from_bytes(self.image.body(call, 4), "little", signed=True)
        self.assertEqual(self.image.body(call - 2, 2), b"\xff\x15")
        self.assertEqual(slot, 0x64ebfb0)
        self.assertEqual(self.image.slots[slot], hex(entry))
        skip = {i for o, _, _ in self.fields for i in range(o, o+4)}
        self.assertEqual(len(skip), 76)
        self.assertEqual(bytes(self.body[i] for i in sorted(skip)), bytes(76))
        self.assertEqual(sum(x == y for x, y in zip(self.body, self.target, strict=True)), 1665)
        self.assertEqual({i for i in range(1729) if self.body[i] != self.target[i]} - skip, set())

    def test_same_size_control_and_mutations(self):
        # Use the placement packet as an independent comparison. The
        # fresh compiler and actual host link are checked by replay.sh.
        source = WORK / "RE-012-i3927-rpc-reply-placement/records.json"
        records = json.loads(source.read_bytes())
        final = records["compiler_result"]
        self.assertEqual(bytes.fromhex(final["compiler"]["body"]), self.body)
        self.assertEqual(final["model_fields"], self.fields)
        exact = self.check["exact"]
        report = dict(final, target=self.target.hex(), compiler={"body": self.body.hex()})
        exact(report)
        with self.assertRaisesRegex(ValueError, "fixed byte"):
            exact(dict(records["early"], target=self.target.hex()))
        with self.assertRaisesRegex(ValueError, "reference order"):
            exact(dict(report, model_fields=self.fields[::-1]))
        with self.assertRaisesRegex(ValueError, "different unwind"):
            exact(dict(report, frames=[final["frames"][0], {}]))
        changed = bytearray(self.body)
        for i in range(len(changed)):
            changed[i] ^= 1
            with self.assertRaises(ValueError, msg=hex(i)):
                exact(dict(report, compiler={"body": changed.hex()}))
            changed[i] ^= 1

    def test_cache_link_extends_the_original_graph(self):
        before = sys.path[:]
        try:
            sys.path.insert(0, str(PACKET))
            inspect = runpy.run_path(str(PACKET / "owners.py"))
        finally:
            sys.path[:] = before
        first = (PACKET / "functions.tsv").read_bytes()
        second = (PACKET / "owners.tsv").read_bytes()
        inspect["compare"](first, second)
        graph = inspect["rows"](second)
        for address, size, fixed in (
            (0x1457050, 8, 4), (0x1456AE0, 306, 270), (0x5A8EEF0, 381, 341),
            (0x5250480, 209, 173), (0x57D76B0, 180, 152),
            (0x5A4FC50, 443, 415), (0x5A59DF0, 283, 255), (0x5A4C3B0, 272, 244),
        ):
            row = graph[address]
            self.assertEqual(self.image.frame(address)["range"], size)
            self.assertEqual((int(row["length"]), int(row["fixed"]), int(row["fixed_equal"])),
                             (size, fixed, fixed))
            self.assertEqual(row["unwind"], "equal")
        self.assertEqual(graph[0x1457050]["sites"], "task+1942,task+2321")
        self.assertEqual(graph[0x5A8EEF0]["sites"], "5a4c110+21")
        self.assertEqual(graph[0x524E570]["fixed_equal"], "811")
        self.assertEqual(graph[0x524E570]["fixed"], "825")
        for va in (0x51DA3A0, 0x51DDA90):
            self.assertEqual(graph[va]["target_length"], "938")
            self.assertEqual(graph[va]["fixed"], "-")
        for original, wrong in (
            (b"task+1942,task+2321", b"task+1941,task+2321"),
            (b"5a8eef0\t5a4c110+21\t381\t381\t341\t341\tequal",
             b"5a8eef0\t5a4c110+21\t381\t381\t340\t341\tequal"),
            (b"\t811\t825\tequal", b"\t825\t825\tequal"),
        ):
            self.assertEqual(second.count(original), 1)
            with self.assertRaises(ValueError):
                inspect["compare"](first, second.replace(original, wrong))
        duplicate = second + second.splitlines(keepends=True)[1]
        with self.assertRaisesRegex(ValueError, "repeated address"):
            inspect["rows"](duplicate)
