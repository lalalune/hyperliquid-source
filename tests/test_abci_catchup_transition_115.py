"""RE-009. Static poll and selector differential fixtures for node #115."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-catchup-transition"


def observations(name):
    with (PACKET / name).open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    return {row["name"]: row["observed"].split("|") for row in rows}


class CatchupTransition115(unittest.TestCase):
    def test_recompute_from_elf_and_reject_23_mutations(self):
        subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")],
                       check=True, capture_output=True, text=True)
        data = json.loads((PACKET / "summary.json").read_text(encoding='utf-8'))
        self.assertEqual(data["target_sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        reached = [(row["start"], row["instructions"], row["reached_instructions"])
                   for row in data["primary_bodies"]]
        self.assertEqual(reached, [("0x2d275d0", 68, 44), ("0x2d23610", 1580, 548),
                                   ("0x2d25620", 1688, 1335)])
        self.assertEqual(len(set(m["address"] for m in data["mutations"])), 23)

    def test_poll_guard_order_and_retained_writes(self):
        rows = observations("vectors.tsv")
        self.assertEqual(len(rows), 39)
        self.assertEqual(rows["ctor-past"][0], "past-ctor")
        self.assertEqual(rows["fixed-bypasses-first"][0], "past-apply")
        self.assertEqual(rows["past-after"][0], "past-select")
        self.assertEqual(rows["past-after-fixed"][0], "ok/3/1")
        self.assertEqual(rows["wrapped"][2:5], [str(2**64-1), "12", "0"])
        self.assertEqual(rows["zero-div"][2:8], ["81", "12", "80", "-", "0", "99"])
        self.assertEqual(rows["older-advancing-bucket"][1], "BQPPX3E")
        self.assertEqual(rows["early-niche"][1], "QPPX2E")
        self.assertEqual(rows["outcomes-short"][:2], ["outcomes", "QPPX3"])
        for n, label in [(64, "ring-limit"), (65, "promote"), (79, "tree-grow")]:
            self.assertEqual(rows[label][0], f"ok/{n}/0")

    def test_selector_clocks_pruning_and_dispatch(self):
        rows = observations("selector.tsv")
        self.assertEqual(len(rows), 42)
        self.assertEqual(rows["mode-two"][1], "-")
        self.assertEqual(rows["freeze-wins"][1], "RFHVM")
        self.assertEqual(rows["cleanup-and-spawn"][1:3], ["RPHDCVM", "1"])
        self.assertEqual(rows["spawn-failure"][:3], ["spawn-error", "M", "-"])
        self.assertEqual(rows["invalid-cleanup"][6:], ["10000*", "-"])
        for n, label in [(32, "promote-both"), (34, "tree-prune")]:
            expected = [str(k) for k in range(n, n+98, 2)] + ["10000*"]
            for history in rows[label][6:]:
                self.assertEqual(history.split(","), expected)
