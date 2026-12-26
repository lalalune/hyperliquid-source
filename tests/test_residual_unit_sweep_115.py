"""Offline replay of the bodies of RE-001-node115-unit-sweep and the packets that use its checker."""
import importlib.util
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet


class Shared:
    """Holds the checks every packet repeats, so no runner collects them without a packet."""

    class Packet:
        name = None

        @classmethod
        def setUpClass(cls):
            spec = importlib.util.spec_from_file_location(cls.name.replace("-", "_"), ITEMS / cls.name / "check.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            cls.check = getattr(module, "check", module)
            cls.node, cls.rows = cls.check.harness.Node(), cls.check.recipes()
            cls.records = json.loads((ITEMS / cls.name / "records.json").read_text())["records"]
            cls.blob = (ITEMS / cls.name / "bodies.bin").read_bytes()

        def test_records_cover_the_recipes(self):
            self.assertEqual([sorted(row["starts"]) for row in self.rows],
                             [[r["start"] for r in self.records if r["recipe"] == i] for i in range(len(self.rows))])
            self.assertTrue(all(r["consistent"] for r in self.records))
            for row in self.rows:
                self.assertTrue((ROOT / row["harness"] / "Cargo.lock").is_file(), row["harness"])

        def test_bodies_equal_the_node_and_controls_fail(self):
            compare = self.check.harness.byte_progress.compare
            for r in self.records:
                body = self.blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
                self.assertEqual(self.check.harness.sha(body), r["source_body_sha256"])
                self.assertTrue(compare(body, self.node.body(r["start"]), r["relocations"])["relocation_qualified"],
                                hex(r["start"]))
            self.check.controls(self.node, self.blob, self.records)

        def test_registered_windows_are_the_records(self):
            found = {}
            for shard in {row["shard"] for row in self.rows}:
                for w in as_registered(l1_shared_before(json.loads((ROOT / shard).read_text())["windows"]), self.name):
                    found[w["id"]] = w
            for _, w in self.check.windows(self.rows, self.records):
                self.assertEqual(found[w["id"]], w)


class UnitSweep(Shared.Packet, unittest.TestCase):
    name = "RE-001-node115-unit-sweep"


class MethodResponse(Shared.Packet, unittest.TestCase):
    name = "RE-001-node115-method-response"


class AddressRecord(Shared.Packet, unittest.TestCase):
    name = "RE-001-node115-address-record-bulk-push"


class BulkPushLayouts(Shared.Packet, unittest.TestCase):
    name = "RE-001-node115-btree-bulk-push-layouts"


class ServerCrates(Shared.Packet, unittest.TestCase):
    name = "RE-001-node115-server-crate-bodies"


class CloneLayouts(Shared.Packet, unittest.TestCase):
    name = "RE-001-node115-btree-clone-layouts"


class InfoServer(Shared.Packet, unittest.TestCase):
    name = "RE-001-node115-info-server-bodies"


class PairPrefix(Shared.Packet, unittest.TestCase):
    name = "RE-002-node115-btree-bulk-push-pair-prefix"


class ServePoll(Shared.Packet, unittest.TestCase):
    name = "RE-012-node115-info-server-serve-poll"


class RevFlag(Shared.Packet, unittest.TestCase):
    name = "RE-002-node115-btree-search-rev-flag"


class EvmKvsBatchWrite(Shared.Packet, unittest.TestCase):
    name = "RE-012-node115-evm-kvs-batch-write"


class EvmKvsPageLoop(Shared.Packet, unittest.TestCase):
    name = "RE-012-node115-evm-kvs-page-loop"


if __name__ == "__main__":
    unittest.main()
