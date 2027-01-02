"""RE-009 abci call-target closure (issue 3923): targets.tsv lists every function that a counted abci
function calls, jumps to or takes the address of, and an independent objdump decode agrees with it.
The counted functions are those of the inventory copy kept with the table, so an inventory rerun leaves it valid."""
import csv
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-call-target-closure"
CURRENT = PACKET / "current"
INVENTORY = CURRENT / "inventory.tsv"
# The tables that a refresh of current/ replaced: counted callers, targets and inventory digest of each. A window that
# was registered between two refreshes may be recorded in the replaced table only.
REPLACED = {
    "inventory-d2e7fc80": (2423, 2190, "d2e7fc80e9f11fa7840a7629b8cf1eaf951304c9a7898fcfd5bb1c83813b2e02"),
    "inventory-ba2a04ef": (2392, 2286, "ba2a04efe7b582eed3e69275cc5376e31a256ed42d303b5f35ecd6448954ef18"),
}
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COLS = ("target_va", "size", "counted_callers", "inventory_set", "how")
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from elf_index import sections  # noqa: E402


def read_targets(directory):
    with (directory / "targets.tsv").open() as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


class AbciCallTargetClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([sys.executable, str(PACKET / "calltargets.py"), "--inventory", str(INVENTORY),
                        "--out", cls.tmp.name], check=True, cwd=ROOT, capture_output=True)
        cls.out = Path(cls.tmp.name)
        cls.rows = read_targets(cls.out)
        cls.snapshots = {folder: read_targets(folder)
                         for folder in (PACKET, *(PACKET / name for name in REPLACED), CURRENT)}
        cls.committed = cls.snapshots[CURRENT]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_binary_columns_reproduce(self):
        self.assertEqual([tuple(r[c] for c in COLS) for r in self.rows],
                         [tuple(r[c] for c in COLS) for r in self.committed])
        self.assertEqual(len(self.committed), 2350)
        summary = json.loads((CURRENT / "summary.json").read_text(encoding='utf-8'))
        self.assertEqual(summary["inventory_sha256"], hashlib.sha256(INVENTORY.read_bytes()).hexdigest())
        with INVENTORY.open() as stream:
            counted = [r["start_va"] for r in csv.DictReader(stream, delimiter="\t") if r["set"] in ("A", "B", "C", "M")]
        self.assertEqual(len(set(counted)), len(counted))
        self.assertEqual(summary["counted_functions"], len(counted))
        self.assertEqual(len(counted), 2410)

    def test_classes_only_move_towards_registered(self):
        self.assertEqual([r["target_va"] for r in self.rows],
                         [r["target_va"] for r in self.committed])
        order = {"unregistered": 0, "registered": 1, "counted": 1}
        for new, old in zip(self.rows, self.committed):
            if old["class"] == "counted":
                self.assertEqual(new["class"], "counted", old["target_va"])
            self.assertGreaterEqual(order[new["class"]], order[old["class"]], old["target_va"])

    def test_registered_extents_survive_inventory_changes(self):
        # A counted callee can also have a window. Check those independently,
        # including historical targets no longer reached by this inventory.
        image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), TARGET)
        text, = (s for s in sections(image) if s["name"] == ".text")
        required = {int(r["target_va"], 16) for table in self.snapshots.values() for r in table if r["window_id"]}
        owners = {}
        for w in load_registry(ROOT)["windows"]:
            if w["target"] == "node115" and w["start"] in required:
                self.assertNotIn(w["start"], owners)
                owners[w["start"]] = w
        for table in self.snapshots.values():
            for r in table:
                if not r["window_id"]:
                    continue
                start, size = int(r["target_va"], 16), int(r["size"])
                self.assertIn(start, owners, r["target_va"])
                owner = owners[start]
                self.assertEqual(owner["end"], start + size, r["target_va"])
                offset = text["offset"] + start - text["address"]
                digest = hashlib.sha256(image[offset:offset + size]).hexdigest()
                self.assertEqual(owner["target_body_sha256"], digest, r["target_va"])

    def test_evm_writers_survive_reader_registration(self):
        packet = PACKET.parent / "RE-011-node115-i17906-evm-writers"
        result = subprocess.run([sys.executable, "-B", str(packet / "replay.py")],
                                cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, (packet / "current-replay.log").read_bytes())

    def test_committed_summary_matches_committed_table(self):
        self.assertEqual(len(self.snapshots[PACKET]), 2096)
        # A kept table that is missing from REPLACED would be read by no test.
        self.assertEqual({p.name for p in PACKET.glob("inventory-*")}, set(REPLACED))
        for name, recorded in REPLACED.items():
            s = json.loads((PACKET / name / "summary.json").read_text(encoding='utf-8'))
            self.assertEqual((s["counted_functions"], s["distinct_targets"], s["inventory_sha256"]), recorded)
        for folder, table in self.snapshots.items():
            s = json.loads((folder / "summary.json").read_text(encoding='utf-8'))
            self.assertEqual(s["target_sha256"], TARGET)
            self.assertEqual(s["distinct_targets"], len(table))
            for cls in ("counted", "registered", "unregistered"):
                rows = [r for r in table if r["class"] == cls]
                self.assertEqual(s["by_class"][cls],
                                 {"targets": len(rows), "bytes": sum(int(r["size"]) for r in rows)})

    @unittest.skipUnless(shutil.which("objdump"), "GNU objdump not installed")
    def test_objdump_decode_agrees(self):
        p = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("disagreements 0", p.stdout)
        self.assertIn("control drop caller of 0x14c3950: detected", p.stdout)
        self.assertIn("control drop caller of 0x141aa00: detected", p.stdout)
        self.assertIn("control move 0x141a8c0 by 1: detected", p.stdout)


if __name__ == "__main__":
    unittest.main()
