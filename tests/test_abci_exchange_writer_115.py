"""Static #115 checks and offline Rust backend controls for the compact Exchange writer."""

import copy
import csv
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-exchange-writer"
SPEC = importlib.util.spec_from_file_location("exchange_writer_115", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


def flipped(data, index):
    result = bytearray(data)
    result[index] ^= 1
    return bytes(result)


class ExchangeWriter115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = verify.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.built = verify.Compiled(verify.build())
        cls.record = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"][0]
        with (PACKET / "fields.tsv").open() as f:
            cls.order = list(csv.DictReader(f, delimiter="\t"))

    def test_complete_compiler_body_callees_and_unwind(self):
        record, calls, fields = verify.prove(self.image, self.built)
        self.assertEqual(record, self.record)
        self.assertEqual(calls, (PACKET / "calls.tsv").read_bytes())
        self.assertEqual(fields, (PACKET / "fields.tsv").read_bytes())
        self.assertEqual(self.built.data, (PACKET / "writer.bin").read_bytes())
        self.assertEqual(verify.compiler_shard(ROOT / verify.SHARD, PACKET.name),
                         verify.shard(verify.sha(self.built.data)))
        result = record["comparison"]
        self.assertEqual((record["instructions"], record["branches"], record["calls"],
                          record["literal_references"]), (1466, 217, 161, 72))
        self.assertEqual((result["bytes"], result["raw_equal_bytes"], result["relocation_bytes"],
                          result["equal_non_relocation_bytes"]), (7009, 6239, 932, 6077))
        self.assertEqual(result["non_relocation_difference_offsets"], [])

    def test_nested_counts_layout_and_stride(self):
        self.assertEqual([int(x["count"]) for x in self.order if x["count"] != "-"],
                         [59, 17, 14, 14, 10, 5])
        exchange = [x["path"].split(".")[-1] for x in self.order if x["path"].count(".") == 1]
        self.assertEqual(len(exchange), 59)
        self.assertEqual(exchange[:4], ["locus", "perp_dexs", "spot_books", "agent_tracker"])
        self.assertEqual(exchange[-3:], ["lhvt", "advt", "msc"])
        self.assertEqual([x["offset"] for x in self.order if x["path"].endswith(".user_states")],
                         ["0x3f0", "0x888"])
        self.assertEqual([(x["offset"], x["stride"]) for x in self.order if x["stride"] != "-"],
                         [("0x2f8", "24"), ("0x550", "24"), ("0x570", "96"),
                          ("0x590", "16"), ("0x8d0", "104"), ("0x8f0", "48")])

    def test_rejects_same_size_direct_collection(self):
        # Removing the inline map serializer changes register allocation.
        source = (PACKET / "writer.rs").read_bytes()
        source = source.replace(b"serialize_map(m, self.se)",
                                b"collect::<N, T>(self.se, Wrapped(m.rows()))")
        source = source.replace(b"fn serialize_map<", b"#[allow(dead_code)]\nfn serialize_map<")
        other = verify.Compiled(verify.build(source))
        relocs = [r for r, _, _ in other.refs]
        self.assertEqual(len(relocs), 233)
        result = verify.compare(other.data, self.image.function(verify.START), relocs)
        self.assertEqual(len(result["non_relocation_difference_offsets"]), 42)
        with self.assertRaisesRegex(ValueError, "different instruction"):
            verify.inspect(self.image, other)

    def test_rejects_changed_code_and_nonzero_rel_fields(self):
        rel = self.record["relocations"]
        bad = copy.copy(self.built)
        for i in [0, 0x1e, 0x37d, 7008]:
            bad.data = flipped(self.built.data, i)
            with self.assertRaisesRegex(ValueError, "different instruction"):
                verify.inspect(self.image, bad)
        for kind in (2, 4):
            position = next(r["offset"] for r in rel if r["kind"] == kind)
            bad.data = flipped(self.built.data, position)
            comparison = verify.compare(bad.data, self.image.function(verify.START), rel)
            self.assertTrue(comparison["relocation_qualified"])
            with self.assertRaisesRegex(ValueError, "invalid relocation"):
                verify.inspect(self.image, bad)

    def test_rejects_moved_masks_and_swapped_callee(self):
        bad = copy.copy(self.built)
        (r, dest, sym), (_, other, other_sym) = self.built.refs[:2]
        for altered in [(dict(r, addend=-3), dest, sym), (dict(r, offset=r["offset"] + 1), dest, sym),
                        (r, other, other_sym)]:
            bad.refs = [altered] + self.built.refs[1:]
            with self.assertRaisesRegex(ValueError, "instruction|relocation|binding"):
                verify.inspect(self.image, bad)

    def test_rejects_changed_parent_and_child_literals(self):
        read = self.image.read
        for path, error in [("exchange", "literal"), ("exchange.bridge2", "fixed key")]:
            address = int(next(row["key_va"] for row in self.order if row["path"] == path), 16)

            def damaged(section, va, size):
                raw = read(section, va, size)
                return flipped(raw, 0) if va == address else raw

            with patch.object(self.image, "read", side_effect=damaged):
                with self.assertRaisesRegex(ValueError, error):
                    verify.inspect(self.image, self.built)

    def test_rejects_changed_iterator_and_cfi(self):
        original = self.image.function

        def bad_iterator(address):
            raw = original(address)
            return flipped(raw, 1) if address == 0x4561E80 else raw

        with patch.object(self.image, "function", side_effect=bad_iterator):
            with self.assertRaisesRegex(ValueError, "deque iterator body"):
                verify.inspect(self.image, self.built)
        record = self.image.record

        def bad_unwind(address):
            raw = record(address)
            return flipped(raw, 20) if address == 0xE51184 else raw

        with patch.object(self.image, "record", side_effect=bad_unwind):
            with self.assertRaisesRegex(ValueError, "CFI"):
                verify.unwind(self.image, self.built)

    def test_named_positional_wrapped_tree_and_failure_prefixes(self):
        with tempfile.TemporaryDirectory() as temp:
            binary = Path(temp) / "checks"
            subprocess.run(verify.COMPILER + ["--edition=2021", "--test", "-Copt-level=2",
                           "-Coverflow-checks=true", str(PACKET / "checks.rs"), "-o", str(binary)],
                           check=True)
            run = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 stdout=subprocess.PIPE, check=False)
            self.assertEqual(run.returncode, 0, run.stdout)
            self.assertIn("3 passed", run.stdout)


if __name__ == "__main__":
    unittest.main()
