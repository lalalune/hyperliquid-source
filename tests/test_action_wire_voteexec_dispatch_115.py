"""Check #115 VoteGlobal table, Rust projection, CFG and LSDA evidence."""
import csv
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-i3912-voteexec-dispatch"
spec = importlib.util.spec_from_file_location("vote_dispatch", HERE / "verify.py")
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
from gnu_binutils import requires_gnu


def rows(name):
    return list(csv.DictReader((HERE / name).read_text(encoding='utf-8').splitlines(), delimiter="\t"))


class VoteDispatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.Target(proof.NODE.read_bytes())
        cls.probe = (HERE / "probe.tsv").read_text(encoding='utf-8')
        cls.records = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        cls.names = {key: [cls.image.label(arrays[0]+16*i) for i in range(n)]
                     for key, (n, _, _, arrays) in proof.WRITER.items()}

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def test_all_typed_cases(self):
        counts, modelled = proof.check_probe(self.names, self.probe)
        self.assertEqual((len(counts), len(modelled), sum(counts.values())), (142, 74, 572))
        self.assertEqual(sum(counts[k] for k in modelled), 273)
        self.assertEqual(proof.digest(self.probe.encode()), self.records["probe_sha256"])
        self.assertEqual(proof.digest(proof.FIXTURE.read_bytes()), self.records["fixture_sha256"])

    def test_every_table_entry(self):
        entries = rows("routes.tsv")
        self.assertEqual(len(entries), 438)
        for i, start in enumerate(proof.EXEC):
            selected = [r for r in entries if r["executor"] == proof.hx(start)]
            self.assertEqual(len({r["target"] for r in selected}), 146)
            self.assertEqual(sum(r["projection"] == "switch" for r in selected), 4)
            self.assertEqual(sum(r["first_call_sites"] == "-" and r["projection"] == "effects"
                                 for r in selected), 48)
            base = proof.TABLE[i]
            for key, names in self.names.items():
                for j, name in enumerate(names):
                    row = selected.pop(0)
                    self.assertEqual(row["path"], key+"."+name if key else name)
                    raw = self.image.read(base + j*4, 4)
                    self.assertEqual(raw.hex(), row["bytes"])
                    self.assertEqual(base + struct.unpack("<i", raw)[0], int(row["target"], 16))
                base += len(names)*4

    def test_call_bytes_and_classes(self):
        calls = rows("calls.tsv")
        self.assertEqual(len(calls), 1437)
        self.assertEqual(sum(c["normal_users"] != "-" for c in calls), 1134)
        self.assertEqual(sum(c["cleanup_roots"] != "-" for c in calls), 303)
        self.assertEqual([c["normal_users"] for c in calls if c["binding"] == "dynamic"], ["EE"]*6)
        for call in calls:
            data = bytes.fromhex(call["bytes"])
            pc = int(call["site"], 16)
            self.assertEqual(self.image.read(pc, len(data)), data)
            if call["binding"] == "direct":
                self.assertEqual(pc+5+struct.unpack("<i", data[1:])[0], int(call["destination"], 16))
        self.assertEqual(len(rows("lsda.tsv")), 582)

    def test_bad_indices_dropped_rows_and_wrong_value(self):
        for old, new in (("0\t0\t77\t1", "0\t0\t77\t2"), ("95\t6\t75\t5", "95\t6\t74\t5"),
                         ("ok,w740=0", "ok,w740=1"), ("ok,w1c58=1", "ok,w1c57=1")):
            mutated = self.probe.replace(old, new, 1)
            self.assertNotEqual(self.probe, mutated)
            with self.assertRaises(ValueError):
                proof.check_probe(self.names, mutated)
        with self.assertRaises(ValueError):
            proof.check_probe(self.names, self.probe.partition("\n")[2])

    @requires_gnu("objdump")
    def test_full_replay_and_changed_edges(self):
        output = proof.evidence(self.image, self.probe)
        proof.replay(output, HERE)
        for file in output:
            with self.assertRaisesRegex(ValueError, "evidence mismatch"):
                proof.replay({file: output[file][1:]}, HERE)

    @requires_gnu("objdump")
    def test_corrupt_switch_and_helper(self):
        image, read = self.image, self.image.read
        external = proof.imports(image)
        _, modelled = proof.check_probe(self.names, self.probe)
        for i, base in enumerate(proof.TABLE):
            # Duplicate the adjacent arm, retaining a real instruction boundary.
            def duplicate(addr, n):
                data = read(addr, n)
                return data[4:8]+data[4:] if addr == base and n == 456 else data
            with patch.object(image, "read", duplicate), self.assertRaisesRegex(ValueError, "cardinality"):
                proof.Graph(image, i, self.names, external)
            graph = proof.Graph(image, i, self.names, external)
            with patch.dict(graph.call, {proof.ROWS[i][3]: 0x446b3f0}), self.assertRaisesRegex(
                    ValueError, "helper dispatch: G"):
                proof.check_calls(graph, modelled)
            pc, = [p for p in graph.leaves["yy"] if graph.ops[p].startswith("je ")]
            with patch.dict(graph.ops, {pc: graph.ops[pc].replace("je ", "jne ")}), \
                    self.assertRaisesRegex(ValueError, "polarity"):
                proof.check_calls(graph, modelled)
            at = graph.roots["y"]
            store = graph.after[at]
            with patch.dict(graph.ops, {store: "nop"}), self.assertRaisesRegex(ValueError, "missing y"):
                proof.check_operands(graph, modelled)


if __name__ == "__main__":
    unittest.main()
