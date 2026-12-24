"""Node #115 Clearinghouse and UserStates pretty JSON writers: committed bodies compare, rebuild when possible."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-i3916-clearinghouse-pretty"
SHARD = ROOT / "research" / "byte-windows" / "risk-clearinghouse-pretty.json"


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskClearinghousePretty115Test(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "records.json").read_text())

    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        total = len(self.doc["records"])
        self.assertIn(f"{total}/{total} complete FDEs relocation-qualified", proc.stdout)
        self.assertIn(" 0 unmatched", proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("rebuild identical", proc.stdout)

    def test_shard_windows_are_records(self):
        rows = {r["id"]: (r["start"], r["end"], r["component"]) for r in self.doc["records"]}
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertTrue(windows)
        for window in windows:
            self.assertEqual((window["start"], window["end"], window["component"]), rows[window["id"]])

    def test_user_states_writer_is_called_by_the_clearinghouse_writer(self):
        parent = next(r for r in self.doc["records"] if r["start"] == 0x4482170)
        self.assertIn("0x446b620", {x["resolved"] for x in parent["relocations"]})

    def test_outcome_spec_writers_load_their_keys(self):
        rows = [r for r in self.doc["records"] if r["start"] in (0x4490790, 0x547c280)]
        self.assertEqual(len(rows), 2)
        for row in rows:
            texts = [x.get("content") or "" for x in row["relocations"]]
            for key in ("r", "n", "d", "k"):
                self.assertIn(repr(key), " ".join(texts))

    def test_book_writers_load_their_keys(self):
        rows = [r for r in self.doc["records"] if r["start"] in (0x38ccce0, 0x38cd8c0)]
        self.assertEqual(len(rows), 2)
        for row, orders in zip(sorted(rows, key=lambda r: r["start"]), ("0x4217f90", "0x4218880")):
            self.assertEqual(row["component"], "orderbook")
            self.assertIn(orders, {x["resolved"] for x in row["relocations"]})
            texts = " ".join(x.get("content") or "" for x in row["relocations"])
            for key in ("halfs", "oid_to_key", "cloid_tracker", "bod", "asset", "last_trade_px", "total_sz"):
                self.assertIn(repr(key), texts)

    def test_reference_oracle_writer_loads_its_keys(self):
        rows = [r for r in self.doc["records"] if r["start"] == 0x3670400]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["component"], "risk")
        resolved = {x["resolved"] for x in row["relocations"]}
        for callee in ("0x46683d0", "0x4665020", "0x4207c20", "0x3c6e510"):
            self.assertIn(callee, resolved)
        texts = " ".join(x.get("content") or "" for x in row["relocations"])
        for key in ("ktm", "utl", "roc", "pxdg"):
            self.assertIn(repr(key), texts)

    def test_epoch_tracker_writer_loads_its_keys(self):
        rows = [r for r in self.doc["records"] if r["start"] == 0x36c6290]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["component"], "staking")
        resolved = {x["resolved"] for x in row["relocations"]}
        for callee in ("0x4648100", "0x43cdf40", "0x36c6dc0", "0x37ba820", "0x37ba420"):
            self.assertIn(callee, resolved)
        texts = " ".join(x.get("content") or "" for x in row["relocations"])
        for key in ("epoch_states", "active_epoch", "cur_epoch_state", "cur_epoch"):
            self.assertIn(repr(key), texts)

    def test_exchange_pt_writer_loads_its_keys(self):
        rows = [r for r in self.doc["records"] if r["start"] == 0x3bf00b0]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["component"], "exchange")
        resolved = {x["resolved"] for x in row["relocations"]}
        for callee in ("0x4663510", "0x3bf0420", "0x46626a0", "0x3bef4a0", "0x46505b0"):
            self.assertIn(callee, resolved)
        texts = " ".join(x.get("content") or "" for x in row["relocations"])
        for key in ("gpa", "gpc", "pgp", "prp", "mdb"):
            self.assertIn(repr(key), texts)

    def test_outcome_deployer_writers_load_their_keys(self):
        rows = [r for r in self.doc["records"] if r["start"] in (0x3c0ab30, 0x275af60, 0x4d7b7d0)]
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertEqual(row["component"], "exchange")
            texts = " ".join(x.get("content") or "" for x in row["relocations"])
            for key in ("at", "ndo", "vnm", "a"):
                self.assertIn(repr(key), texts)

    def test_field_names_are_loaded_by_the_body(self):
        texts = " ".join(x.get("content") or "" for r in self.doc["records"] for x in r["relocations"])
        for key in ("meta", "user_states", "total_net_deposit", "halted_assets", "isolated_oracle", "znfn",
                    "user_to_state", "users_with_positions", "check_all_users_for_liquidatables", "asset_to_oi_szi", "a", "o", "c"):
            self.assertIn(repr(key), texts)


if __name__ == "__main__":
    unittest.main()
